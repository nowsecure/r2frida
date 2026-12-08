import config from "../../config.js";
import { getPtr } from "../utils.js";
import r2 from "../r2.js";
import { nextArm64Address } from "./arm64-step.js";
import {
    breakpointJsonObject,
    parseWatchpointSpec,
    renderBreakpointR2,
    renderWatchpointR2,
    type WatchpointCondition,
    watchpointJsonObject,
    type WatchpointSpec,
} from "./breakpoint-model.js";
import { reportException } from "./signals.js";

// One map holds every breakpoint kind (sw/hw/wp). Software breakpoints are
// registered under both of their patch addresses, hardware ones and watchpoints
// under their single address.
const breakpoints = new Map<string, Breakpoint>();
let suspended = false;
type StoppedThread = { context: CpuContext; breakpoint: Breakpoint | null };
type Step = { source: StoppedThread; patch: CodePatch };
const stoppedThreads = new Map<number, StoppedThread>();
let currentStop: StoppedThread | null = null;
let step: Step | null = null;
let closing = false;
const closingSoftwareTraps = new Set<string>();
const closingHardwareTraps = new Map<string, Breakpoint>();
export let currentThreadContext: CpuContext | null = null;

function _refreshCurrentStop(): void {
    currentStop = null;
    for (const stop of stoppedThreads.values()) {
        currentStop = stop;
    }
    currentThreadContext = currentStop?.context ?? null;
}

// Hardware breakpoints and watchpoints share the same physical debug
// registers, so their ids come from a single pool reclaimed on removal.
let nextHwId = 0;
const freeHwIds: number[] = [];
const _allocHwId = (): number => freeHwIds.pop() ?? nextHwId++;
const _freeHwId = (id: number): void => {
    if (id >= 0) {
        freeHwIds.push(id);
    }
};

function _isX86(): boolean {
    return Process.arch === "ia32" || Process.arch === "x64";
}

type BpHit = { address: NativePointer; bp: Breakpoint };

// x86 reports INT3 traps one byte past the applied 0xcc patch; rewind onto it.
function _x86SoftwareBreakpointHit(
    address: NativePointer,
    context: CpuContext,
    type: string,
    bp: Breakpoint | undefined,
): BpHit | null {
    if (!_isX86() || type !== "breakpoint" || (bp && bp.kind !== "sw")) {
        return null;
    }
    const hitAddress = address.sub(1);
    const candidate = breakpoints.get(hitAddress.toString());
    if (!candidate || candidate.kind !== "sw") {
        return null;
    }
    const patch = candidate.patches.find((p) => p.address.equals(hitAddress));
    if (!patch?._applied) {
        return null;
    }
    context.pc = hitAddress;
    return { address: hitAddress, bp: candidate };
}

initExceptionHandler();

export function initExceptionHandler(): void {
    Process.setExceptionHandler(({ address, context, type }) => {
        if (closing && (type === "breakpoint" || type === "single-step")) {
            const pc = _isX86() && type === "breakpoint" ? address.sub(1) : address;
            if (closingSoftwareTraps.has(pc.toString())) {
                context.pc = pc;
                return true;
            }
        }
        if (
            step?.patch._applied && step.patch.address.equals(address) &&
            (type === "breakpoint" || type === "single-step")
        ) {
            const bp = step.source.breakpoint;
            step.patch.disable();
            step = null;
            if (bp?.enabled && breakpoints.get(bp.address.toString()) === bp) {
                bp.setBreakpoint();
            }
            const threadId = Process.getCurrentThreadId();
            _waitForResume(context, null, {
                cmd: config.getString("cmd.bps"),
                continue: false,
                threadId,
                message: config.getBoolean("cmd.hitinfo") ||
                        config.getBoolean("hook.verbose")
                    ? `Step at ${address} thread ${threadId}`
                    : undefined,
            });
            return true;
        }
        let hitAddress = address;
        const key = hitAddress.toString();
        let bp = breakpoints.get(key) ?? closingHardwareTraps.get(key);
        const x86Hit = _x86SoftwareBreakpointHit(address, context, type, bp);
        if (x86Hit !== null) {
            hitAddress = x86Hit.address;
            bp = x86Hit.bp;
        }
        let addressHit: NativePointer | null = null;
        let operandHit: any = null;
        if (!bp && (closing ? closingHardwareTraps.size > 0 : isWatchpointEnabled())) {
            const inst = Instruction.parse(address);
            if ("operands" in inst) {
                for (const op of inst.operands) {
                    if (op.type === "mem") {
                        addressHit = _memoryOperandAddress(op, context);
                        if (addressHit !== null) {
                            const wp = _watchpointForAddress(addressHit);
                            if (wp !== null) {
                                bp = wp;
                                operandHit = op;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if (!bp) {
            reportException(type, address);
            return false;
        }
        if (closing) {
            return bp.kind === "sw" ||
                ((type === "breakpoint" || type === "single-step") &&
                    bp.appliesToThread(Process.getCurrentThreadId()));
        }
        let hasBreakpointHit: boolean;
        if (bp.kind === "sw") {
            hasBreakpointHit = bp.patches.findIndex((p) =>
                p.address.equals(hitAddress)
            ) === 0;
        } else {
            hasBreakpointHit =
                bp.appliesToThread(Process.getCurrentThreadId()) &&
                ["breakpoint", "single-step"].includes(type);
        }
        if (hasBreakpointHit) {
            const stanza = _breakpointHitStanza(
                bp, hitAddress, addressHit, operandHit, type,
            );
            if (_waitForResume(context, bp, stanza)) {
                return true;
            }
            if (bp.kind !== "sw" && breakpoints.get(bp.address.toString()) === bp) {
                bp.unsetBreakpoint();
            }
            if (bp.temporary) {
                bp.removeAfterStep = true;
            }
        }
        // sw breakpoints need the post-hit single-step to restore the patch
        if (bp.removeAfterStep && (!hasBreakpointHit || bp.kind !== "sw")) {
            _breakpointRemove(bp);
            return true;
        }
        const afterBp = bp.kind === "wp"
            ? bp
            : breakpoints.get(hitAddress.toString());
        if (afterBp) {
            afterBp.toggle();
        }
        return true;
    });
}

function _waitForResume(
    context: CpuContext,
    bp: Breakpoint | null,
    stanza: { threadId: number; [key: string]: unknown },
): boolean {
    const stop = { context, breakpoint: bp };
    stoppedThreads.set(stanza.threadId, stop);
    currentStop = stop;
    currentThreadContext = context;
    send({ name: "breakpoint-event", stanza });

    let stepping = false;
    for (;;) {
        let resume = false;
        recv("breakpoint-action-" + stanza.threadId, ({ action }) => {
            if (action === "resume") {
                resume = true;
            } else {
                console.log("TODO: exceptionHandler: " + action);
            }
        }).wait();
        if (!resume) {
            continue;
        }
        if (closing) {
            break;
        }
        if (step?.source === stop) {
            try {
                step.patch.enable();
                if (bp && breakpoints.get(bp.address.toString()) === bp) {
                    if (bp.temporary) {
                        _breakpointRemove(bp);
                    } else {
                        bp.unsetBreakpoint();
                    }
                }
                stepping = true;
            } catch (error) {
                step.patch.disable();
                step = null;
                send({
                    name: "breakpoint-event",
                    stanza: {
                        threadId: stanza.threadId,
                        continue: false,
                        message: `Could not arm step breakpoint: ${error}`,
                    },
                });
                continue;
            }
        }
        break;
    }
    stoppedThreads.delete(stanza.threadId);
    _refreshCurrentStop();
    if (closing && stoppedThreads.size === 0) {
        send({ name: "close-resumed", stanza: {} });
    }
    if (config.getBoolean("hook.verbose")) {
        console.log("Continue thread(s).");
    }
    return stepping || closing;
}

// === command surface ========================================================
// db / dbw and friends are thin wrappers over the shared helpers below.

export function setBreakpoint(args: string[]): string | void {
    return _listSetOrUnset(args, "bp");
}

export function setWatchpoint(args: string[]): string | void {
    return _listSetOrUnset(args, "wp");
}

export function unsetBreakpoint(args: string[]): string | void {
    return _listSetOrUnset(["-" + (args[0] ?? "")], "bp");
}

export function unsetWatchpoint(args: string[]): string | void {
    return _listSetOrUnset(["-" + (args[0] ?? "")], "wp");
}

export function setBreakpointCommand(args: string[]): string | void {
    return _setCommand(args, "bp", false);
}

export function setBreakpointCommandContinue(args: string[]): string | void {
    return _setCommand(args, "bp", true);
}

export function setWatchpointCommand(args: string[]): string | void {
    return _setCommand(args, "wp", false);
}

export function setWatchpointCommandContinue(args: string[]): string | void {
    return _setCommand(args, "wp", true);
}

export function breakpointEnable(args: string[]): string | void {
    return _setEnabled(args, "bp", true);
}

export function breakpointDisable(args: string[]): string | void {
    return _setEnabled(args, "bp", false);
}

export function watchpointEnable(args: string[]): string | void {
    return _setEnabled(args, "wp", true);
}

export function watchpointDisable(args: string[]): string | void {
    return _setEnabled(args, "wp", false);
}

export function toggleBreakpoint(args: string[]): string | void {
    return _toggleEnabled(args, "bp");
}

export function toggleWatchpoint(args: string[]): string | void {
    return _toggleEnabled(args, "wp");
}

export function breakpointUnsetAll(_: string[]): void {
    if (step) {
        step.patch.disable();
        step = null;
    }
    for (const bp of _unique(_isNativeBreakpoint)) {
        _breakpointRemove(bp);
    }
}

export function watchpointUnsetAll(_: string[]): void {
    for (const wp of _unique(_isWatchpoint)) {
        _breakpointRemove(wp);
    }
}

export function prepareClose(): boolean {
    closing = true;
    const entries = _unique(() => true);
    for (const bp of entries) {
        if (bp.applied) {
            closingHardwareTraps.set(bp.address.toString(), bp);
        }
    }
    // The exception handler can still receive traps raised before restoration.
    const patches = entries.flatMap((bp) => bp.patches);
    if (step) {
        patches.push(step.patch);
    }
    for (const patch of patches) {
        if (patch._applied) {
            closingSoftwareTraps.add(patch.address.toString());
        }
    }
    const errors: string[] = [];
    try {
        step?.patch.disable();
        step = null;
    } catch (error) {
        errors.push(`Step breakpoint: ${error}`);
    }
    for (const bp of entries) {
        try {
            _breakpointRemove(bp);
        } catch (error) {
            errors.push(`${bp._label} at ${bp.address}: ${error}`);
        }
    }
    if (errors.length > 0) {
        closing = false;
        closingSoftwareTraps.clear();
        closingHardwareTraps.clear();
        throw new Error(errors.join("; "));
    }
    return stoppedThreads.size > 0;
}

export function breakpointJson(): string {
    return JSON.stringify(breakpointJsonObject(_unique(_isNativeBreakpoint)));
}

export function watchpointJson(): string {
    return JSON.stringify(watchpointJsonObject(_unique(_isWatchpoint)));
}

export function breakpointR2(_: string[]): string {
    return renderBreakpointR2(_unique(_isNativeBreakpoint));
}

export function watchpointR2(_: string[]): string {
    return renderWatchpointR2(_unique(_isWatchpoint));
}

/**
 * Continues execution of the program if it is currently suspended.
 */
export function breakpointContinue(_args: string[]): Promise<string> {
    if (suspended) {
        suspended = false;
        return r2.hostCmd(":dc");
    }
    return Promise.resolve("Continue thread(s).");
}

/**
 * Sets a temporary breakpoint and continues execution until it is hit.
 */
export function setBreakpointContinueUntil(
    args: string[],
): Promise<string> | string | void {
    if (args.length === 0) {
        return _breakpointList();
    } else if (args[0].startsWith("-")) {
        return unsetBreakpoint([args[0].substring(1)]);
    }
    const result = _breakpointSet(args, true, !suspended);
    if (result === true) {
        return breakpointContinue([]);
    }
    if (typeof result === "string") {
        return result;
    }
}

export function breakpointStep(args: string[]): string {
    if (closing) {
        return "Session is closing";
    }
    if (args.length !== 0) {
        return "Usage: :ds";
    }
    if (Process.arch !== "arm64") {
        return "Instruction stepping is only supported on ARM64";
    }
    if (!currentStop || currentStop.breakpoint?.kind === "wp") {
        return "Stop at a native breakpoint before stepping";
    }
    if (step) {
        return "An instruction step is already pending";
    }
    const { context, breakpoint: bp } = currentStop;
    const pc = context.pc;
    try {
        const instruction = (
            bp?.kind === "sw" && bp.address.equals(pc)
                ? bp.patches[0].insn
                : Instruction.parse(pc)
        ) as Arm64Instruction;
        const next = nextArm64Address(instruction, context as Arm64CpuContext);
        if (next.equals(pc) || next.isNull()) {
            return `Cannot step to ${next}`;
        }
        const owner = breakpoints.get(next.toString());
        // The stopped software breakpoint already reserves its fall-through.
        if (owner && (owner !== bp || !owner.patches[1]?.address.equals(next))) {
            return _addressTaken(next)!;
        }
        step = { source: currentStop, patch: new CodePatch(next) };
        return `Step to ${next} with :dc.`;
    } catch (error) {
        return `Cannot prepare instruction step: ${error}`;
    }
}

export function isSuspended(): boolean {
    return suspended;
}

export function setSuspended(v: boolean): void {
    suspended = v;
}

// === shared command helpers =================================================

type BpClass = "bp" | "wp";

function _lookup(args: string[], cls: BpClass): Breakpoint | string {
    const addr = getPtr(args[0]).toString();
    const bp = breakpoints.get(addr);
    return bp && (cls === "wp" ? bp.kind === "wp" : bp.kind !== "wp")
        ? bp
        : `${
            cls === "wp" ? "Watchpoint" : "Breakpoint"
        } at ${addr} does not exist`;
}

function _listSetOrUnset(args: string[], cls: BpClass): string | void {
    const isWp = cls === "wp";
    const noun = isWp ? "Watchpoint" : "Breakpoint";
    if (args.length === 0) {
        return isWp ? _watchpointList() : _breakpointList();
    }
    if (args[0].startsWith("-")) {
        const result = _breakpointUnset(args[0].substring(1), cls);
        return result === true
            ? `${noun} at ${args[0].substring(1)} unset`
            : result;
    }
    const result = isWp ? _watchpointSet(args) : _breakpointSet(args);
    return result === true
        ? `${noun} at ${args[0]} set`
        : (result || undefined);
}

function _setCommand(
    args: string[],
    cls: BpClass,
    continueAfterHit: boolean,
): string | void {
    const isWp = cls === "wp";
    if (args.length < 2) {
        return isWp
            ? "Usage: dbwc [address-of-watchpoint] [r2-command-to-run-when-hit]"
            : "Usage: dbc [address-of-breakpoint] [r2-command-to-run-when-hit]";
    }
    const address = getPtr(args[0]);
    let bp = breakpoints.get(address.toString());
    let message = "";
    if (isWp) {
        if (!bp || bp.kind !== "wp") {
            return `Watchpoint at ${args[0]} does not exist`;
        }
    } else if (!bp || bp.kind === "wp") {
        const result = _breakpointSet(args);
        if (result === true) {
            message = `Breakpoint at ${args[0]} set`;
        } else if (typeof result === "string") {
            return result;
        }
        bp = breakpoints.get(address.toString());
    }
    if (bp && bp.address.equals(address)) {
        bp.cmd = args.slice(1).join(" ");
        bp.continueAfterHit = continueAfterHit;
    }
    return message;
}

function _setEnabled(
    args: string[],
    cls: BpClass,
    enabled: boolean,
): string | void {
    if (closing) {
        return "Session is closing";
    }
    const isWp = cls === "wp";
    if (args.length === 0) {
        const verb = enabled ? "e" : "d";
        return isWp ? `Usage: dbw${verb} [addr]` : `Usage: db${verb} [addr]`;
    }
    const bp = _lookup(args, cls);
    if (typeof bp !== "string" && bp.enabled !== enabled) {
        return enabled ? bp.enable() : bp.disable();
    }
    return typeof bp === "string" ? bp : undefined;
}

function _toggleEnabled(args: string[], cls: BpClass): string | void {
    if (closing) {
        return "Session is closing";
    }
    const bp = _lookup(args, cls);
    return typeof bp === "string"
        ? bp
        : bp.enabled
        ? bp.disable()
        : bp.enable();
}

// === internal breakpoint/watchpoint logic ===================================

function _breakpointList(): string {
    const bps = _unique(_isNativeBreakpoint).map((bp) =>
        [`(${bp.kind})`, bp.address.toString(), bp.enabled.toString(), bp.cmd]
            .join(" ")
    );
    return bps.length ? bps.join("\n") : "No breakpoints set";
}

function _watchpointList(): string {
    const wps = _unique(_isWatchpoint).map((wp) =>
        [
            "(wp)",
            wp.address.toString(),
            wp.size.toString(),
            wp.condition,
            wp.enabled.toString(),
            wp.cmd,
        ].join(" ")
    );
    return wps.length ? wps.join("\n") : "No watchpoints set";
}

function _breakpointSet(
    args: string[],
    temporary = false,
    continueAfterHit = false,
): true | string {
    if (closing) {
        return "Session is closing";
    }
    const address = args[0];
    if (address.startsWith("java:")) {
        return "Breakpoints only work on native code";
    }
    const ptrAddr = getPtr(address);
    if (ptrAddr.equals(ptr("0"))) {
        return "Invalid pointer";
    }
    const taken = _addressTaken(ptrAddr);
    if (taken !== null) {
        return taken;
    }
    if (config.getBoolean("dbg.hwbp")) {
        const threads = _targetThreads();
        const bp = new Breakpoint(
            "hw",
            _allocHwId(),
            threads,
            ptrAddr,
            {
                temporary,
                continueAfterHit,
            },
        );
        _armHw(bp);
        breakpoints.set(bp.address.toString(), bp);
        return true;
    }
    const p1 = new CodePatch(ptrAddr);
    const p2 = new CodePatch((p1.insn as any).next);
    // refuse to patch a location already occupied by another sw breakpoint's
    // patch, which would capture a live 0xcc as its "original" bytes
    if (_addressTaken(p2.address) !== null) {
        return `Breakpoint at ${p2.address.toString()} already exists`;
    }
    // no _targetThreads() here: sw breakpoints are code patches that apply to
    // every thread, and enumerating threads snapshots their cpu contexts via
    // a fork+ptrace helper that can wedge the process on linux
    const bp = new Breakpoint("sw", -1, [], ptrAddr, {
        temporary,
        continueAfterHit,
        patches: [p1, p2],
    });
    breakpoints.set(p1.address.toString(), bp);
    breakpoints.set(p2.address.toString(), bp);
    p1.toggle();
    return true;
}

function _watchpointSet(args: string[]): true | string {
    if (closing) {
        return "Session is closing";
    }
    if (args[0]?.startsWith("java:")) {
        return "Watchpoints only work on native code";
    }
    const spec = _parseWatchpointSpec(args);
    if (typeof spec === "string") {
        return spec;
    }
    const { address, size, condition } = spec;
    const ptrAddr = getPtr(address);
    const taken = _addressTaken(ptrAddr);
    if (taken !== null) {
        return taken;
    }
    const threads = _targetThreads();
    const wp = new Breakpoint("wp", _allocHwId(), threads, ptrAddr, {
        size,
        condition,
    });
    _armHw(wp);
    breakpoints.set(wp.address.toString(), wp);
    return true;
}

// breakpoints and watchpoints share the same map key
function _addressTaken(at: NativePointer): string | null {
    if (step?.patch.address.equals(at)) {
        return `Step breakpoint at ${at} already exists`;
    }
    const existing = breakpoints.get(at.toString());
    if (existing === undefined) {
        return null;
    }
    const what = existing.kind === "wp" ? "Watchpoint" : "Breakpoint";
    return `${what} at ${at.toString()} already exists`;
}

// give the debug register slot back when it cannot be armed
function _armHw(bp: Breakpoint): void {
    try {
        bp.setBreakpoint();
    } catch (e) {
        _freeHwId(bp.id);
        throw e;
    }
}

function _breakpointUnset(addrArg: string, cls: BpClass): true | string {
    const bp = _lookup([addrArg], cls);
    if (typeof bp === "string") {
        return bp;
    }
    _breakpointRemove(bp);
    return true;
}

// The thread(s) a hardware breakpoint/watchpoint is armed on. Defaults to every
// thread so a breakpoint fires regardless of which thread runs the code; set
// dbg.bpthread to a thread id to scope it to a single thread.
function _targetThreads(): ThreadDetails[] {
    const threads = Process.enumerateThreads();
    if (threads.length === 0) {
        throw new Error(
            "No threads available, you may want to resume the process. See :dc and :dpt",
        );
    }
    const tid = config.getNumber("dbg.bpthread");
    if (tid > 0) {
        const only = threads.find((t) => t.id === tid);
        if (only) {
            return [only];
        }
    }
    return threads;
}

function isWatchpointEnabled(): boolean {
    return _unique(_isWatchpoint).some((wp) => wp.enabled);
}

function _parseWatchpointSpec(args: string[]): WatchpointSpec | string {
    const parsed = parseWatchpointSpec(
        args,
        config.getNumber("dbg.wpsize"),
    );
    return parsed.ok ? parsed.spec : parsed.message;
}

function _isNativeBreakpoint(bp: Breakpoint): boolean {
    return bp.kind === "sw" || bp.kind === "hw";
}

function _isWatchpoint(bp: Breakpoint): boolean {
    return bp.kind === "wp";
}

function _watchpointForAddress(address: NativePointer): Breakpoint | null {
    const candidates = closing ? closingHardwareTraps.values() : _unique(_isWatchpoint);
    for (const wp of candidates) {
        if (wp.kind !== "wp" || (!closing && !wp.enabled)) {
            continue;
        }
        const end = wp.address.add(wp.size);
        if (address.compare(wp.address) >= 0 && address.compare(end) < 0) {
            return wp;
        }
    }
    return null;
}

function _memoryOperandAddress(
    operand: any,
    context: any,
): NativePointer | null {
    const v = operand.value;
    let result = 0n;
    let haveRegister = false;
    if (v?.base !== undefined && context[v.base] !== undefined) {
        result += BigInt(context[v.base].toString());
        haveRegister = true;
    }
    if (v?.index !== undefined && context[v.index] !== undefined) {
        result += BigInt(context[v.index].toString()) * BigInt(v.scale ?? 1);
        haveRegister = true;
    }
    if (!haveRegister) {
        return null;
    }
    return ptr("0x" + (result + BigInt(v.disp ?? 0)).toString(16));
}

function _breakpointHitStanza(
    bp: Breakpoint,
    instruction: NativePointer,
    hitAddress: NativePointer | null,
    operand: any,
    exceptionType: string,
): any {
    const address = bp.address.toString();
    const instructionAddress = instruction.toString();
    const threadId = Process.getCurrentThreadId();
    const stanza: any = {
        cmd: [bp.cmd, config.getString("cmd.bps")].filter(Boolean).join(";"),
        continue: bp.continueAfterHit,
        kind: bp.kind,
        id: bp.id,
        address,
        instruction: instructionAddress,
        threadId,
        exception: exceptionType,
    };
    if (bp.kind === "wp") {
        stanza.hit = hitAddress !== null ? hitAddress.toString() : address;
        stanza.size = bp.size;
        stanza.condition = bp.condition;
        const access = operand && (operand.access || operand.value?.access);
        if (["r", "w", "rw"].indexOf(access) !== -1) {
            stanza.access = access;
        }
    }
    if (config.getBoolean("cmd.hitinfo") || config.getBoolean("hook.verbose")) {
        if (bp.kind === "wp") {
            const access = stanza.access ? ` ${stanza.access}` : "";
            stanza.message =
                `Watchpoint ${address}${access} hit at ${stanza.hit} ` +
                `by ${instructionAddress} thread ${threadId}`;
        } else {
            stanza.message =
                `Breakpoint ${address} hit at ${instructionAddress} ` +
                `thread ${threadId}`;
        }
    }
    return stanza;
}

function _unique(predicate: (bp: Breakpoint) => boolean): Breakpoint[] {
    const seen = new Set<Breakpoint>();
    const result: Breakpoint[] = [];
    for (const bp of breakpoints.values()) {
        if (seen.has(bp) || !predicate(bp)) {
            continue;
        }
        seen.add(bp);
        result.push(bp);
    }
    return result;
}

function _breakpointRemove(bp: Breakpoint): void {
    if (bp.kind === "sw" || bp.applied) {
        bp.unsetBreakpoint();
    }
    if (bp.kind === "sw") {
        for (const p of bp.patches) {
            breakpoints.delete(p.address.toString());
        }
        return;
    }
    breakpoints.delete(bp.address.toString());
    _freeHwId(bp.id);
}

/**
 * Platform-specific software breakpoint instruction (BRK on arm64, INT3 else).
 */
export function _breakpointInstruction(): ArrayBufferLike {
    if (Process.arch === "arm64") {
        return new Uint8Array([0x60, 0x00, 0x20, 0xd4]).buffer;
    }
    return new Uint8Array([0xcc]).buffer;
}

export class CodePatch {
    insn: any;
    _newData: any;
    _originalData: any;
    _applied: boolean;
    address: NativePointer;
    constructor(address: NativePointer) {
        const insn = Instruction.parse(address);
        this.address = address;
        this.insn = insn;
        this._newData = _breakpointInstruction();
        this._originalData = address.readByteArray(insn.size);
        this._applied = false;
    }

    toggle() {
        this._apply(this._applied ? this._originalData : this._newData);
        this._applied = !this._applied;
    }

    enable() {
        if (!this._applied) {
            this.toggle();
        }
    }

    disable() {
        if (this._applied) {
            this.toggle();
        }
    }

    _apply(data: any) {
        Memory.patchCode(this.address, data.byteLength, (code) => {
            code.writeByteArray(data);
        });
    }
}

type BpKind = "sw" | "hw" | "wp";

// Unified breakpoint/watchpoint. Software ones are backed by two CodePatches
// (the breakpoint + its step-over trampoline); hardware ones and watchpoints
// are backed by per-thread debug registers (id is the register slot).
class Breakpoint {
    kind: BpKind;
    id: number;
    address: NativePointer;
    threads: ThreadDetails[];
    cmd: string;
    enabled: boolean;
    temporary: boolean;
    removeAfterStep: boolean;
    continueAfterHit: boolean;
    applied: boolean;
    patches: CodePatch[];
    size: number;
    condition: WatchpointCondition;

    constructor(
        kind: BpKind,
        id: number,
        threads: ThreadDetails[],
        address: NativePointer,
        opts: {
            cmd?: string;
            enabled?: boolean;
            temporary?: boolean;
            continueAfterHit?: boolean;
            patches?: CodePatch[];
            size?: number;
            condition?: WatchpointCondition;
        } = {},
    ) {
        this.kind = kind;
        this.id = id;
        this.threads = threads;
        this.address = address;
        this.cmd = opts.cmd ?? "";
        this.enabled = opts.enabled ?? true;
        this.temporary = opts.temporary ?? false;
        this.removeAfterStep = false;
        this.continueAfterHit = opts.continueAfterHit ?? false;
        this.applied = false;
        this.patches = opts.patches ?? [];
        this.size = opts.size ?? 0;
        this.condition = opts.condition ?? "rw";
    }

    get _label(): string {
        switch (this.kind) {
            case "wp":
                return "Watchpoint";
            case "hw":
                return "Hardware Breakpoint";
            default:
                return "Software Breakpoint";
        }
    }

    appliesToThread(tid: number): boolean {
        return this.threads.some((t) => t.id === tid);
    }

    setBreakpoint(): void {
        if (this.kind === "sw") {
            // arm only the trap patch; the step-over patch is toggled in on a
            // hit, and arming both here would desync the toggle() state machine
            this.patches[0].enable();
            return;
        }
        for (const t of this.threads) {
            if (this.kind === "wp") {
                t.setHardwareWatchpoint(
                    this.id,
                    this.address,
                    this.size,
                    this.condition,
                );
            } else {
                t.setHardwareBreakpoint(this.id, this.address);
            }
        }
        this.applied = true;
    }

    unsetBreakpoint(): void {
        const errors: string[] = [];
        if (this.kind === "sw") {
            for (const p of this.patches) {
                try {
                    p.disable();
                } catch (error) {
                    errors.push(`${p.address}: ${error}`);
                }
            }
        } else {
            for (const t of this.threads) {
                try {
                    if (this.kind === "wp") {
                        t.unsetHardwareWatchpoint(this.id);
                    } else {
                        t.unsetHardwareBreakpoint(this.id);
                    }
                } catch (error) {
                    if (Process.findThreadById(t.id) !== null) {
                        errors.push(`Thread ${t.id}: ${error}`);
                    }
                }
            }
        }
        if (errors.length > 0) {
            throw new Error(errors.join("; "));
        }
        this.applied = false;
    }

    enable(): string {
        this.enabled = true;
        this.setBreakpoint();
        return `Enable ${this._label} at ${this.address.toString()}`;
    }

    disable(): string {
        this.enabled = false;
        this.unsetBreakpoint();
        return `Disable ${this._label} at ${this.address.toString()}`;
    }

    toggle(): void {
        if (this.kind === "sw") {
            for (const p of this.patches) {
                p.toggle();
            }
            return;
        }
        // Defer re-arming the debug register so execution can step past the
        // faulting instruction first; bail if the bp was removed meanwhile so a
        // freed register id is never reprogrammed.
        setTimeout(() => {
            if (closing || breakpoints.get(this.address.toString()) !== this) {
                return;
            }
            if (this.applied) {
                this.unsetBreakpoint();
            } else {
                this.setBreakpoint();
            }
        }, 100);
    }
}
