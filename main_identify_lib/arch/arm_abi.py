"""AAPCS32/AAPCS64 boundary, using IDA's native register IDs."""
from dataclasses import dataclass
from functools import lru_cache

import ida_idp

from .abi import MicrocodeABI


@dataclass(frozen=True)
class ProcessorRegisters:
    general: tuple
    stack: int
    frame: int
    link: int


@lru_cache(maxsize=2)
def processor_registers(bits):
    names = tuple("X%d" % i for i in range(31)) if bits == 64 else tuple("R%d" % i for i in range(13))
    general = tuple(ida_idp.str2reg(name) for name in names)
    stack = ida_idp.str2reg("SP")
    frame = ida_idp.str2reg("X29" if bits == 64 else "R11")
    link = ida_idp.str2reg("X30" if bits == 64 else "LR")
    if any(reg < 0 for reg in general + (stack, frame, link)):
        raise ValueError("IDA did not provide the expected ARM register IDs.")
    return ProcessorRegisters(general, stack, frame, link)


class ARMABI(MicrocodeABI):
    def __init__(self, backend):
        self.ptr = backend.bits // 8
        self.return_address_size = 0  # BL/BLR keep the return PC in LR.
        self.processor = processor_registers(backend.bits)
        p = self.processor
        registers = tuple(self.to_micro(reg) for reg in p.general)
        self.result = registers[0]
        self.stack = self.to_micro(p.stack)
        self.frame = self.to_micro(p.frame)
        self.argument_registers = registers[:8 if self.ptr == 8 else 4]
        # Windows reserves X18 for its platform state; on Linux it is scratch.
        self.volatile_registers = (registers[:19 if backend.format == "ELF" else 18]
                                   if self.ptr == 8 else registers[:4] + (registers[12],)) + (self.to_micro(p.link),)
        # Go's compiler/runtime reserve X26 (arm64) and R7 (arm) for closures.
        self.closure = registers[26 if self.ptr == 8 else 7]
        self.callback_registers = self.argument_registers[:2]
        self.candidate_registers = self.argument_registers[:2]
        self.context_registers = self.argument_registers
        self.escape_registers = registers[:9] if self.ptr == 8 else self.argument_registers
