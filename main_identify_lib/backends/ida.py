"""IDA 9.x adapter for Hex-Rays microcode main recovery."""
from itertools import islice

import ida_bytes
import ida_funcs
import ida_fixup
import ida_ida
import ida_idaapi
import ida_idp
import ida_kernwin
import ida_name
import ida_nalt
import ida_segment
import ida_segregs
import ida_ua
import ida_xref
import idautils

from ..arch.x86_operands import decode_memory_operand
from .regions import CodeRegion, collect_region
from ..model import Instruction, DecodedOperand
from ..formats.go import MAGICS as GO_MAGICS, parse_table


class Cancelled(Exception):
    pass


class IDABackend:
    @staticmethod
    def is_switch_dispatch(ea):
        return ida_nalt.get_switch_info(ea) is not None

    def __init__(self, use_names=True, interactive=False):
        self.processor = ida_ida.inf_get_procname()
        if self.processor not in ("metapc", "ARM"):
            raise ValueError("Only x86/x64 and ARM/AArch64 processors are supported.")
        self.bits = 64 if ida_ida.inf_is_64bit() else 32
        if ida_ida.inf_is_16bit():
            raise ValueError("16-bit programs are not supported.")
        if ida_ida.inf_is_be():
            raise ValueError("Big-endian programs are not supported.")
        filetype = ida_ida.inf_get_filetype()
        self.format = "PE" if filetype == ida_ida.f_PE else "ELF" if filetype == ida_ida.f_ELF else ""
        if not self.format:
            raise ValueError("Only PE and ELF executables are supported.")
        self.entry = ida_ida.inf_get_start_ea()
        self.use_names = use_names
        self.interactive = interactive
        self._instructions = {}
        if self.processor == "ARM":
            from ..arch.arm_abi import processor_registers
        else:
            from ..arch.x86_abi import processor_registers
        self.processor_registers = processor_registers(self.bits)
        self.go_quantum = 4 if self.processor == "ARM" else 1
        self._names = dict(idautils.Names()) if use_names else {}
        self._functions = None
        self._imports = {}
        self._go_tables = []
        self._go_evidence = None
        for module in range(ida_nalt.get_import_module_qty()):
            def record_import(ea, name, ordinal):
                if name:
                    self._imports[ea] = name
                return True
            ida_nalt.enum_import_names(module, record_import)

    def create_tracer(self, call_analysis=False):
        from .hexrays import MicroTracer
        return MicroTracer(self, call_analysis=call_analysis)

    def import_name(self, ea):
        """Loader import metadata survives stripping; never consult user names."""
        return self._imports.get(ea, "")

    def code_address(self, ea):
        if ea is not None and self.processor == "ARM" and self.bits == 32:
            return ea & ~1  # Thumb function pointers encode the ISA in bit zero.
        return ea

    def thunk_target(self, ea):
        owner = ida_funcs.get_func(ea) if ea is not None else None
        if owner and owner.start_ea == ea and owner.flags & ida_funcs.FUNC_THUNK:
            target = ida_funcs.calc_thunk_func_target(owner)
            if isinstance(target, tuple):
                target = target[0]
            if target != ida_idaapi.BADADDR:
                return self.code_address(target)
        return None

    def data_refs_from(self, ea):
        return tuple(idautils.DataRefsFrom(ea))

    def is_readonly(self, ea, size=1):
        seg = ida_segment.getseg(ea)
        return bool(seg and seg.type != ida_segment.SEG_XTRN
                    and not seg.perm & ida_segment.SEGPERM_WRITE
                    and ea + size <= seg.end_ea)

    def literal_references(self, literals, max_hits=64):
        """Find exact bytes in packed string pools, independent of IDA names.

        Go strings need not be terminated or individually defined as IDA items.
        Scan overlapped chunks, then use exact interior-address data xrefs.
        """
        found = {literal: [] for literal in literals}
        seen = set()
        overlap = max(map(len, literals), default=1) - 1
        for start in idautils.Segments():
            seg = ida_segment.getseg(start)
            if seg.type == ida_segment.SEG_XTRN:
                continue
            for address in range(seg.start_ea, seg.end_ea, 1024 * 1024):
                self.check_cancelled()
                data = ida_bytes.get_bytes(address, min(1024 * 1024 + overlap, seg.end_ea-address)) or b""
                for literal in literals:
                    offset = data.find(literal)
                    while offset >= 0:
                        ea = address + offset
                        if (literal, ea) not in seen and len(found[literal]) < max_hits:
                            seen.add((literal, ea))
                            for ref in idautils.DataRefsTo(ea):
                                code_refs = [ref] if self.is_code(ref) else []
                                # ARM literal pools hold an absolute pointer;
                                # the LDR refers to the pool, not the string.
                                if not code_refs and self.read_int(ref, self.bits//8) == ea:
                                    code_refs = [at for at in islice(idautils.DataRefsTo(ref), 128)
                                                 if self.is_code(at)]
                                for at in code_refs:
                                    if (ea, at) not in found[literal]:
                                        found[literal].append((ea, at))
                                    if len(found[literal]) >= max_hits:
                                        break
                                if len(found[literal]) >= max_hits:
                                    break
                        offset = data.find(literal, offset+1)
        return found

    def go_markers(self):
        if self._go_evidence is not None:
            return list(self._go_evidence)
        evidence, seen, modified_seen = set(), set(), set()
        for start in idautils.Segments():
            seg = ida_segment.getseg(start)
            if seg.type == ida_segment.SEG_XTRN:
                continue
            for ea in range(seg.start_ea, seg.end_ea, 1024 * 1024):
                self.check_cancelled()
                data = ida_bytes.get_bytes(ea, min(1024 * 1024 + 32, seg.end_ea - ea))
                if data and b"\xff Go buildinf:" in data:
                    evidence.add("Go build information magic")
                if not data:
                    continue
                for magic in GO_MAGICS:
                    signature = magic+bytes((0,0,self.go_quantum,self.bits//8))
                    offset = data.find(signature)
                    while offset >= 0:
                        header = ea+offset
                        if header not in seen and len(seen) < 64:
                            seen.add(header)
                            table = parse_table(header,self.bits,ida_bytes.get_bytes,
                                                idautils.DataRefsTo,self.is_code,quantum=self.go_quantum)
                            if table is not None:
                                self._go_tables.append(table)
                                evidence.add("Validated Go pclntab function ranges")
                        offset = data.find(signature,offset+1)
                # Modified runtimes can change the four magic bytes while
                # retaining the PC table layout. Accept only full moduledata
                # correlation; this does not infer any function from its name.
                suffix = bytes((0,0,self.go_quantum,self.bits//8))
                offset = data.find(suffix)
                while offset >= 0:
                    header = ea+offset-4
                    if (header >= seg.start_ea and header % (self.bits//8) == 0
                            and offset >= 4 and data[offset-4:offset] not in GO_MAGICS
                            and header not in modified_seen and len(modified_seen) < 256):
                        modified_seen.add(header)
                        table = parse_table(header,self.bits,ida_bytes.get_bytes,
                                            idautils.DataRefsTo,self.is_code,allow_modified=True,quantum=self.go_quantum)
                        if table is not None:
                            self._go_tables.append(table)
                            evidence.add("Go PC table with modified magic verified by moduledata")
                    offset = data.find(suffix,offset+1)
        self._go_evidence = sorted(evidence)
        return list(self._go_evidence)

    def go_function_bounds(self, ea):
        for table in self._go_tables:
            bounds = table.bounds(ea)
            if bounds:
                return bounds
        return None

    def go_decode_diagnostics(self):
        if self.processor != "ARM" or self.bits != 32:
            return []
        thumb = ida_idp.str2reg("T")
        result = []
        for table in self._go_tables:
            starts = table.starts[:-1]
            if len(starts) < 8:
                continue
            probes = [starts[len(starts)*n//8] for n in range(1, 8)]
            if sum(ea % 4 == 0 and ida_segregs.get_sreg(ea, thumb) == 1 for ea in probes) >= 4:
                result.append("Go ARM code at 0x%x..0x%x is decoded as Thumb (T=1); reanalyse this Go text range in ARM mode (T=0), then scan again. The plugin does not rewrite IDB instruction modes." % (table.starts[0], table.starts[-1]))
        return result

    def go_function_start(self, ea):
        self.go_markers()
        bounds = self.go_function_bounds(ea)
        return bounds[0] if bounds else self.function_start(ea)

    def is_legacy_go_function(self, ea):
        return any(table.legacy and table.bounds(ea) is not None
                   and table.bounds(ea)[0] == ea for table in self._go_tables)

    def is_static_go_funcval(self, ea, target):
        """Corroborate an initialized pointer, without claiming RW is readonly."""
        bounds = self.go_function_bounds(target)
        if not bounds or bounds[0] != target or self.read_int(ea,self.bits//8) != target:
            return False
        fixup = ida_fixup.fixup_data_t()
        if (not fixup.get(ea) or fixup.is_unused() or fixup.calc_size() != self.bits//8
                or fixup.get_base()+fixup.off+fixup.displacement != target):
            return False
        return not any(x.type == ida_xref.dr_W for at in range(ea,ea+self.bits//8)
                       for x in idautils.XrefsTo(at,0))

    def is_library(self):
        # PE headers are often not mapped into the IDB address space.
        return self.format == "PE" and ida_ida.inf_is_dll()

    def check_cancelled(self):
        if self.interactive and ida_kernwin.user_cancelled():
            raise Cancelled()

    def functions(self):
        if self._functions is None:
            self._functions = tuple(idautils.Functions())
        return self._functions

    def function_start(self, ea):
        if ea is None or not 0 <= ea < (1 << self.bits) or ea == ida_idaapi.BADADDR:
            return None
        f = ida_funcs.get_func(ea)
        return f.start_ea if f else None

    def is_function(self, ea):
        return self.function_start(ea) == ea and self.is_code(ea)

    def is_code(self, ea):
        if ea is None or not 0 <= ea < (1 << self.bits):
            return False
        seg = ida_segment.getseg(ea)
        # Unpacked/loaded databases can retain RW section permissions even
        # where IDA has defined real instructions. Require explicit code in a
        # mapped, non-external segment; never decode arbitrary data as code.
        return bool(seg and seg.type != ida_segment.SEG_XTRN and
                    ida_bytes.is_code(ida_bytes.get_full_flags(ea)))

    def is_callable(self, ea):
        # Evidence that this is a call/vtable target comes from the analyzer;
        # accept a defined instruction head even if IDA missed the function.
        ea = self.code_address(ea)
        return self.is_code(ea) and ida_bytes.is_head(ida_bytes.get_full_flags(ea))

    def name(self, ea):
        if not self.use_names or ea is None:
            return ""
        raw = self._names.get(ea) or ida_name.get_name(ea) or ""
        demangled = ida_name.demangle_name(raw, ida_ida.inf_get_short_demnames())
        return (demangled or raw)

    def read_int(self, ea, size):
        if size not in (1, 2, 4, 8) or ea < 0:
            return None
        data = ida_bytes.get_bytes(ea, size)
        return int.from_bytes(data, "little") if data is not None and len(data) == size else None

    def _operand(self, insn, op):
        width = ida_ua.get_dtype_size(op.dtype)
        if width < 0:
            width = 0
        if op.type == ida_ua.o_reg:
            return DecodedOperand("reg", reg=op.reg, width=width)
        if op.type == ida_ua.o_imm:
            return DecodedOperand("imm", value=op.value, width=width)
        if op.type in (ida_ua.o_near, ida_ua.o_far):
            return DecodedOperand("near", value=op.addr, width=width)
        if op.type in (ida_ua.o_mem, ida_ua.o_phrase, ida_ua.o_displ):
            if self.processor == "ARM":
                # Register and memory calculations are left to microcode.
                # Only an absolute machine operand is used by thunk lookup.
                return DecodedOperand("mem", value=op.addr, width=width) if op.type == ida_ua.o_mem else DecodedOperand("unknown", width=width)
            return decode_memory_operand(
                absolute=op.type == ida_ua.o_mem, phrase=op.phrase,
                has_sib=bool(op.specflag1), sib=op.specflag2, rex=insn.insnpref,
                displacement=op.addr if op.type != ida_ua.o_phrase else 0,
                width=width, bits=self.bits, segment=insn.segpref,
                native_address=bool(insn.auxpref & 0x1000),
                vector_index="gather" in insn.get_canon_mnem() or "scatter" in insn.get_canon_mnem())
        return DecodedOperand("unknown", width=width)

    def _decode(self, ea):
        ins = ida_ua.insn_t()
        if not ida_ua.decode_insn(ins, ea):
            return None
        ops = tuple(self._operand(ins, o) for o in ins.ops if o.type != ida_ua.o_void)
        flow, transfer = "", None
        if self.processor == "ARM":
            refs = tuple(idautils.CodeRefsFrom(ea, False))
            falls = ea + ins.size in idautils.CodeRefsFrom(ea, True)
            if ida_idp.is_call_insn(ins):
                flow = "call"
                transfer = ops[0] if ops else None
            elif ida_idp.is_ret_insn(ins):
                flow = "branch" if falls else "return"
            elif ida_idp.is_basic_block_end(ins, False):
                if refs or ins.get_canon_feature() & ida_idp.CF_JUMP:
                    flow = "branch" if falls else "jump"
                    transfer = next((op for op in reversed(ops) if op.kind == "near"), None)
                    if transfer is None and ins.get_canon_mnem().lower() in ("br", "bx"):
                        transfer = ops[0] if ops else None
                    if transfer is None and len(refs) == 1:
                        transfer = DecodedOperand("mem", value=refs[0], width=self.bits//8)
                elif not falls:
                    flow = "stop"
        else:
            flow = None
        return Instruction(ea, ins.size, ins.get_canon_mnem().lower(), ops, flow, transfer)

    def instructions(self, start, limit=4096):
        start = self.code_address(start)
        key = (start, limit)
        if key in self._instructions:
            return self._instructions[key]
        if not self.is_callable(start):
            return {}
        owner = ida_funcs.get_func(start)
        go_bounds = self.go_function_bounds(start)

        def decode(ea):
            return self._decode(ea)

        def boundary(ea):
            if ea == start:
                return False
            if go_bounds and not go_bounds[0] <= ea < go_bounds[1]:
                return True
            other = ida_funcs.get_func(ea)
            if other is not None:
                if other.start_ea == ea:
                    return True
                if owner is not None and other.start_ea != owner.start_ea:
                    return True
            # Calls can reveal entry points that IDA merged into another
            # function. Ordinary conditional jumps and data refs do not.
            return any(x.type in (ida_xref.fl_CN, ida_xref.fl_CF)
                       for x in idautils.XrefsTo(ea, 0))

        result = collect_region(start, decode, self.is_callable, boundary,
                                self.is_noreturn, limit=limit,
                                check_cancelled=self.check_cancelled,
                                stack_register=self.processor_registers.stack)
        self._instructions[key] = result
        return result

    def go_call_instructions(self, start, limit=4096):
        """Defined code across a validated Go function's fragmented IDA ranges.

        Only call-graph discovery uses this view. Gaps stay disconnected: no
        decoding of data/undefined bytes and no invented fallthrough edges.
        """
        bounds = self.go_function_bounds(start)
        if not bounds or bounds[0] != start:
            return self.instructions(start, limit)
        key = (start, limit, "go_calls")
        if key in self._instructions:
            return self._instructions[key]
        result = CodeRegion()
        result.all_blocks = True
        for ea in idautils.Heads(*bounds):
            self.check_cancelled()
            if not self.is_callable(ea):
                continue
            if len(result) >= limit:
                result.truncated = True
                break
            ins = self._decode(ea)
            if ins is None or ea + ins.size > bounds[1]:
                continue
            result[ea] = ins
        self._instructions[key] = result
        return result

    def is_noreturn(self, target):
        f = ida_funcs.get_func(target) if target is not None else None
        return bool(f and f.start_ea == target and f.flags & ida_funcs.FUNC_NORET)

    def rust_panic_locations(self, function):
        """Validate referenced Rust Location records without selecting by name."""
        ptr = self.bits // 8
        locations = set()
        for instruction in self.instructions(function, 4096):
            for address in self.data_refs_from(instruction):
                filename = self.read_int(address, ptr)
                length = self.read_int(address+ptr, ptr)
                line = self.read_int(address+2*ptr, 4)
                column = self.read_int(address+2*ptr+4, 4)
                if (filename is None or length is None or not 3 <= length <= 4096
                        or line is None or not 0 < line <= 10_000_000
                        or column is None or not 0 < column <= 1_000_000):
                    continue
                data = ida_bytes.get_bytes(filename, length)
                if data and len(data) == length and data.endswith(b".rs") and b"\0" not in data:
                    locations.add(address)
        return sorted(locations)

    def rust_markers(self):
        needles = (b"/rustc/", b"library/std/src/", b"library\\std\\src\\",
                   b".rustup", b"__rust_end_short_backtrace__", b"RUST_BACKTRACE",
                   b"Rust cannot catch foreign exceptions",
                   b"fatal runtime error: initialization or cleanup bug")
        found = set()
        for start in idautils.Segments():
            seg = ida_segment.getseg(start)
            if seg.type == ida_segment.SEG_XTRN:
                continue
            for ea in range(seg.start_ea, seg.end_ea, 1024 * 1024):
                self.check_cancelled()
                size = min(1024 * 1024 + 128, seg.end_ea - ea)
                data = ida_bytes.get_bytes(ea, size)
                if data:
                    found.update(n.decode("ascii") for n in needles if n in data)
            if len(found) >= 3:
                break
        return sorted(found)

    @property
    def input_path(self):
        return ida_nalt.get_input_file_path()
