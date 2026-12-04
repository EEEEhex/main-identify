"""The x86/x64 processor-to-microcode and calling-convention boundary.

Canonical register names are resolved once through IDA. Subregisters come from
op_t.reg and reg2mreg(), never a handwritten alias table. Context dictionary
keys are micro-register IDs; byte ranges keep partial writes distinct.
"""
from dataclasses import dataclass
from functools import lru_cache

import ida_idp

from .abi import MicrocodeABI


@dataclass(frozen=True)
class ProcessorRegisters:
    accumulator: int
    counter: int
    data: int
    base: int
    stack: int
    frame: int
    source: int
    destination: int
    extended: tuple


@lru_cache(maxsize=2)
def processor_registers(bits):
    prefix = "r" if bits == 64 else "e"
    basic = tuple(ida_idp.str2reg(prefix + suffix)
                  for suffix in ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di"))
    extended = tuple(ida_idp.str2reg("r%d" % n) for n in range(8, 16)) if bits == 64 else ()
    if any(reg < 0 for reg in basic + extended):
        raise ValueError("IDA did not provide the expected x86 register IDs.")
    return ProcessorRegisters(*basic, extended)


class X86ABI(MicrocodeABI):
    def __init__(self, backend):
        self.ptr = backend.bits // 8
        self.return_address_size = self.ptr
        self.processor = processor_registers(backend.bits)
        p = self.processor
        self.result = self.to_micro(p.accumulator)
        self.stack = self.to_micro(p.stack)
        self.frame = self.to_micro(p.frame)
        self.counter = self.to_micro(p.counter)
        self.data = self.to_micro(p.data)
        self.closure = self.data
        extended = tuple(self.to_micro(r) for r in p.extended)
        source, destination = self.to_micro(p.source), self.to_micro(p.destination)
        self.argument_registers = ()
        if self.ptr == 8:
            self.argument_registers = ((self.counter, self.data) + extended[:2]
                                       if backend.format == "PE" else
                                       (destination, source, self.data, self.counter) + extended[:2])
        self.volatile_registers = (self.result, self.counter, self.data) + extended[:4]
        if self.ptr == 8 and backend.format == "ELF":
            self.volatile_registers += (source, destination)
        self.callback_registers = (self.counter, self.data, self.result)
        self.candidate_registers = (self.counter, self.data)
        self.context_registers = self.argument_registers or self.callback_registers

    def environment_context(self, environment):
        return {self.counter: environment} if self.ptr == 4 else {}
