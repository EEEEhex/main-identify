"""Bounded microcode use/def proof that a formed stack address stays local."""
import ida_hexrays as h


def explicit_stack_read(ins, off, size):
    operands = [ins.l, ins.r] + ([ins.d] if ins.opcode == h.m_stx else [])
    for operand in operands:
        if operand.t == h.mop_S and operand.s.off < off+size and off < operand.s.off+operand.size:
            return True
        if operand.t == h.mop_d and explicit_stack_read(operand.d, off, size):
            return True
    return False


def stays_local(context, source, at, target, position):
    """Follow copies of an address until the queried program point.

    Forming an address, or saving it in a private stack cell, does not expose
    it to every intervening call. Unknown uses, aliases and budgets fail closed.
    """
    image, abi = context.im, context.abi
    initial = context.location(image.blocks[source][at].d)
    if initial is None or initial[0] not in ("r", "s"):
        return False
    pending = [(source, at+1, frozenset((initial,)))]
    visited = {}
    steps = 0
    while pending:
        block, start, incoming = pending.pop()
        if not context.address_precedes(block, start, target, position):
            continue
        key = (block, start)
        prior = visited.get(key, frozenset())
        if key in visited and incoming <= prior:
            continue
        state = set(incoming | prior)
        visited[key] = frozenset(state)
        end = position if block == target and start <= position else len(image.blocks[block])
        for index in range(start, end):
            steps += 1
            if steps > 4096:
                return False
            if steps % 128 == 0:
                context.b.check_cancelled()
            ins = image.blocks[block][index]
            uses = image.uses[block, index]
            must, _ = image.defs[block, index]
            calls = context.calls_in(ins)
            if calls:
                exposed = getattr(abi, "escape_registers", abi.context_registers)
                arguments = h.mlist_t()
                for call in calls:
                    if call.d.t == h.mop_f:
                        for argument in call.d.f.args:
                            image.mba.get_mblock(block).append_use_list(arguments, argument, h.MAY_ACCESS)
                for kind, off, size in state:
                    wanted = context.location_list(kind, off, size)
                    if (kind == "r" and any(reg < off+size and off < reg+abi.ptr for reg in exposed)):
                        return False
                    if arguments.has_common(wanted):
                        return False
                    if kind == "s" and context.raw_address_taken(off, size, block, index):
                        return False
                state = {loc for loc in state
                         if not must.includes(context.location_list(*loc))
                         and (loc[0] != "r" or not abi.is_volatile(loc[1], loc[2]))}
                continue
            used = any(uses.has_common(context.location_list(kind, off, size))
                       and (kind != "s" or explicit_stack_read(ins, off, size)
                            or context.raw_address_taken(off, size, block, index))
                       for kind, off, size in state)
            destination = context.location(ins.d)
            if used and (ins.opcode not in (h.m_mov, h.m_xdu, h.m_xds, h.m_add, h.m_sub)
                         or destination is None or destination[0] not in ("r", "s")):
                return False
            state = {loc for loc in state if not must.includes(context.location_list(*loc))}
            if used:
                state.add(destination)
            if not state:
                break
        if not state or (block == target and start <= position):
            continue
        pending.extend((successor, 0, frozenset(state))
                       for successor in image.mba.get_mblock(block).succset)
    return True
