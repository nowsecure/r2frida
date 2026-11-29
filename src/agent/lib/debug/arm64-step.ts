export function nextArm64Address(
    instruction: Arm64Instruction,
    context: Arm64CpuContext,
): NativePointer {
    const { mnemonic, operands, next } = instruction;
    switch (mnemonic) {
        case "b":
        case "bl":
            return immediateAddress(operands[0]);
        case "br":
        case "blr":
            return registerValue(context, operands[0]);
        case "ret":
            return operands.length === 0
                ? context.lr
                : registerValue(context, operands[0]);
        case "cbz":
        case "cbnz": {
            const zero = registerValue(context, operands[0]).isNull();
            return zero === (mnemonic === "cbz")
                ? immediateAddress(operands[1])
                : next;
        }
        case "tbz":
        case "tbnz": {
            const value = registerValue(context, operands[0]);
            const bit = operands[1];
            if (bit?.type !== "imm") {
                throw new Error("Expected a bit index");
            }
            const zero = value.and(ptr(1).shl(bit.value)).isNull();
            return zero === (mnemonic === "tbz")
                ? immediateAddress(operands[2])
                : next;
        }
    }
    const condition = /^(?:b|bc)\.(.+)$/.exec(mnemonic)?.[1];
    if (condition) {
        return conditionHolds(condition, context.nzcv)
            ? immediateAddress(operands[0])
            : next;
    }
    if (
        /^(?:br|blr|ret|eret|drps|b[lr]?a[ab]|svc|hvc|smc|brk|hlt|udf)/.test(
            mnemonic,
        ) ||
        instruction.groups.some((group) =>
            ["jump", "call", "ret", "iret", "int", "branch_relative"].includes(
                group,
            )
        )
    ) {
        throw new Error(`Cannot step over ${mnemonic}`);
    }
    return next;
}

function immediateAddress(operand: Arm64Operand | undefined): NativePointer {
    if (operand?.type !== "imm") {
        throw new Error("Expected an immediate branch address");
    }
    return ptr(operand.value.toString());
}

function registerValue(
    context: Arm64CpuContext,
    operand: Arm64Operand | undefined,
): NativePointer {
    if (operand?.type !== "reg") {
        throw new Error("Expected a branch register");
    }
    const register = operand.value;
    const isWord = register.startsWith("w");
    const name = isWord ? "x" + register.slice(1) : register;
    switch (name) {
        case "xzr":
            return ptr(0);
        case "x29":
            return isWord ? context.fp.and("0xffffffff") : context.fp;
        case "x30":
            return isWord ? context.lr.and("0xffffffff") : context.lr;
    }
    const value = context[name as keyof Arm64CpuContext];
    if (!(value instanceof NativePointer)) {
        throw new Error(`Unavailable ARM64 register ${register}`);
    }
    return isWord ? value.and("0xffffffff") : value;
}

function conditionHolds(condition: string, nzcv: number): boolean {
    const negative = (nzcv & 0x80000000) !== 0;
    const zero = (nzcv & 0x40000000) !== 0;
    const carry = (nzcv & 0x20000000) !== 0;
    const overflow = (nzcv & 0x10000000) !== 0;
    switch (condition) {
        case "eq": return zero;
        case "ne": return !zero;
        case "cs":
        case "hs": return carry;
        case "cc":
        case "lo": return !carry;
        case "mi": return negative;
        case "pl": return !negative;
        case "vs": return overflow;
        case "vc": return !overflow;
        case "hi": return carry && !zero;
        case "ls": return !carry || zero;
        case "ge": return negative === overflow;
        case "lt": return negative !== overflow;
        case "gt": return !zero && negative === overflow;
        case "le": return zero || negative !== overflow;
        case "al":
        case "nv": return true;
        default: throw new Error(`Unknown ARM64 condition ${condition}`);
    }
}
