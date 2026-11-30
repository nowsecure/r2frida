import { traceEmit } from "../../log.js";
import { _kill } from "../sys.js";

const linux = Process.platform === "linux";
const darwin = Process.platform === "darwin";
const signalNames = (linux
    ? "HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH IO PWR SYS"
    : darwin
    ? "HUP INT QUIT ILL TRAP ABRT EMT FPE KILL BUS SEGV SYS PIPE ALRM TERM URG STOP TSTP CONT CHLD TTIN TTOU IO XCPU XFSZ VTALRM PROF WINCH INFO USR1 USR2"
    : "").split(" ");
const maxSignal = linux ? 64 : darwin ? 31 : 0;
const nullPointer = ptr(0);

function signalName(signum: number): string | undefined {
    const name = signalNames[signum - 1];
    return name ? `SIG${name}` : undefined;
}

function signalNumber(arg: string): number {
    if (/^(?:\d+|0x[\da-f]+)$/i.test(arg)) {
        return Number(arg);
    }
    const name = arg.toUpperCase().replace(/^SIG/, "");
    const canonical = name === "IOT" ? "ABRT" : linux && name === "POLL" ? "IO" : name;
    const index = signalNames.indexOf(canonical);
    return canonical && index !== -1 ? index + 1 : NaN;
}

function signalLabel(signum: number): string {
    const name = signalName(signum);
    return name ? `${name} (${signum})` : `${signum}`;
}

function handlerName(handler: NativePointer): string {
    if (handler.isNull()) {
        return "SIG_DFL";
    }
    return handler.equals(ptr(1)) ? "SIG_IGN" : handler.toString();
}

function signalApi() {
    const address = maxSignal && Module.findGlobalExportByName("sigaction");
    if (!address) {
        throw new Error("Signal handler inspection is unavailable on this target");
    }
    const bionic = linux && Module.findGlobalExportByName("__system_property_get") !== null;
    const sigaction64 = bionic ? Module.findGlobalExportByName("sigaction64") : null;
    const sigaction = new NativeFunction(address, "int", ["int", "pointer", "pointer"]);
    // Bionic LP64 places sa_flags before the handler. The other layouts start with the handler.
    const handlerOffset = bionic && Process.pointerSize === 8 ? Process.pointerSize : 0;
    const readHandler = (action: NativePointer) => action.add(handlerOffset).readPointer().strip();
    return {
        read(signum: number): NativePointer | null {
            // Each call needs its own buffer because native calls can run concurrently.
            const action = Memory.alloc(256);
            return sigaction(signum, nullPointer, action) === 0
                ? readHandler(action)
                : null;
        },
        readHandler,
        address,
        sigaction64,
    };
}

type SignalWatch = {
    handler: NativePointer;
    listener?: InvocationListener;
    revision: number;
};

const watched = new Map<number, SignalWatch>();
let registrationHooks: InvocationListener[] = [];
let traceExceptions = false;

export function reportException(type: string, address: NativePointer): void {
    if (traceExceptions) {
        traceEmit(`Native exception ${type} at ${address} on thread ${Process.getCurrentThreadId()}`);
    }
}

function watchHandler(signum: number, handler: NativePointer): void {
    const previous = watched.get(signum);
    if (previous?.handler.equals(handler)) {
        return;
    }
    const label = signalLabel(signum);
    if (previous) {
        traceEmit(`Signal ${label} handler changed ${handlerName(previous.handler)} -> ${handlerName(handler)}`);
    }
    const watch: SignalWatch = previous ?? { handler, revision: 0 };
    watch.listener?.detach();
    watch.listener = undefined;
    watch.handler = handler;
    watched.set(signum, watch);
    if (handler.compare(ptr(1)) <= 0) {
        return;
    }
    try {
        watch.listener = Interceptor.attach(handler, {
            onEnter(args) {
                if (args[0].toInt32() === signum && watched.get(signum) === watch && watch.handler.equals(handler)) {
                    traceEmit(`Signal ${label} handler ${handler} invoked on thread ${this.threadId}`);
                }
            },
        });
    } catch (e) {
        traceEmit(`Cannot trace signal ${label} handler ${handler}: ${e}`);
    }
}

function watchRegistrations(api: ReturnType<typeof signalApi>): void {
    const addresses = new Set<string>();
    const hooks: InvocationListener[] = [];
    function attach(address: NativePointer | null, kind: "action" | "handler" | "ignore") {
        if (address === null || addresses.has(address.toString())) {
            return;
        }
        hooks.push(Interceptor.attach(address, {
            onEnter(args) {
                const signum = args[0].toInt32();
                const watch = watched.get(signum);
                if (!watch || (kind === "action" && args[1].isNull())) {
                    return;
                }
                try {
                    const handler = kind === "action" ? api.readHandler(args[1])
                        : kind === "ignore" ? ptr(1) : args[1].strip();
                    this.registration = { signum, watch, handler };
                } catch (_) {
                    // Leave unreadable sigaction arguments for libc to handle.
                }
            },
            onLeave(result) {
                const registration = this.registration as {
                    signum: number;
                    watch: SignalWatch;
                    handler: NativePointer;
                } | undefined;
                if (!registration || (kind === "handler" ? result.equals(ptr(-1)) : result.toInt32() !== 0)) {
                    return;
                }
                const { signum, watch, handler } = registration;
                if (watched.get(signum) !== watch) {
                    return;
                }
                // Install the listener before returning to the caller. sigset(SIG_HOLD)
                // blocks delivery without changing the handler.
                if (!handler.equals(ptr(darwin ? 5 : 2))) {
                    watchHandler(signum, handler);
                }
                // Outside the hook, sigaction sees Frida's virtual dispositions too.
                // Resample in case concurrent registrations returned out of order.
                const revision = ++watch.revision;
                const isCurrent = () => watched.get(signum) === watch && watch.revision === revision;
                setImmediate(() => {
                    if (!isCurrent()) {
                        return;
                    }
                    const current = api.read(signum);
                    if (current !== null && isCurrent()) {
                        watchHandler(signum, current);
                    }
                });
            },
        }));
        addresses.add(address.toString());
    }
    try {
        attach(api.address, "action");
        attach(api.sigaction64, "action");
        for (const name of ["signal", "bsd_signal", "sysv_signal", "ssignal", "sigset"]) {
            attach(Module.findGlobalExportByName(name), "handler");
        }
        attach(Module.findGlobalExportByName("sigignore"), "ignore");
    } catch (e) {
        hooks.forEach((hook) => hook.detach());
        throw e;
    }
    registrationHooks = hooks;
}

function unwatchSignal(signum: number): void {
    watched.get(signum)?.listener?.detach();
    watched.delete(signum);
    if (watched.size === 0) {
        registrationHooks.forEach((hook) => hook.detach());
        registrationHooks = [];
    }
}

export function clearSignalTrace(): string {
    for (const signum of watched.keys()) {
        unwatchSignal(signum);
    }
    traceExceptions = false;
    return "";
}

export function clearSignalOption(args: string[]): string {
    if (args.length !== 1) {
        return "Usage: :dko- <signal|exception>";
    }
    const [target] = args;
    if (target === "exception") {
        traceExceptions = false;
        return "";
    }
    const signum = signalNumber(target);
    if (!(signum > 0 && signum <= maxSignal)) {
        return `Invalid signal: ${target}`;
    }
    unwatchSignal(signum);
    return "";
}

function formatSignalOption(signum: number): string {
    return [signum, signalName(signum), watched.has(signum) ? "trace" : ""].filter(Boolean).join(" ");
}

export function signalOptions(args: string[]): string {
    const [target, option] = args;
    if (args.length === 0) {
        const options = Array.from(watched.keys()).sort((a, b) => a - b)
            .map(formatSignalOption);
        if (traceExceptions) {
            options.push("exception trace");
        }
        return options.join("\n");
    }
    if (args.length > 2 || (option !== undefined && option !== "trace") ||
        (target === "*" && option === undefined)) {
        return "Usage: :dko [signal|*|exception] [trace]";
    }
    if (target === "exception") {
        if (option === undefined) {
            return traceExceptions ? "exception trace" : "exception";
        }
        traceExceptions = true;
        return "";
    }
    const signum = signalNumber(target);
    if (target !== "*" && !(signum > 0 && signum <= maxSignal)) {
        return `Invalid signal: ${target}`;
    }
    if (option === undefined) {
        return formatSignalOption(signum);
    }
    const api = signalApi();
    const numbers = target === "*"
        ? Array.from({ length: maxSignal }, (_, i) => i + 1)
        : [signum];
    const catchable = numbers.filter((num) => !["SIGKILL", "SIGSTOP"].includes(signalName(num) ?? ""))
        .flatMap((num) => {
            const handler = api.read(num);
            return handler === null ? [] : [{ num, handler }];
        });
    if (catchable.length === 0) {
        return `Cannot trace signal: ${target}`;
    }
    if (!registrationHooks.length) {
        watchRegistrations(api);
    }
    for (const { num, handler } of catchable) {
        watchHandler(num, handler);
    }
    return "";
}

export function listSignalsJson() {
    const api = signalApi();
    const signals = [];
    for (let signum = 1; signum <= maxSignal; signum++) {
        const handler = api.read(signum);
        if (handler !== null) {
            signals.push({
                signum,
                name: signalName(signum) ?? null,
                handler: handlerName(handler),
                option: watched.has(signum) ? "trace" : null,
            });
        }
    }
    return signals;
}

export function signalCommand(args: string[]): string {
    if (args.length === 0) {
        return listSignalsJson().map(({ signum, name, handler, option }) =>
            [signum, name, handler, option].filter((value) => value !== null).join(" ")
        ).join("\n");
    }
    if (args.length > 2) {
        return "Usage: :dk [pid] <signal>";
    }
    const signum = signalNumber(args[args.length - 1]);
    if (!(signum >= 0 && signum <= 0x7fffffff)) {
        return `Invalid signal: ${args[args.length - 1]}`;
    }
    const pid = args.length === 2 ? Number(args[0]) : Process.id;
    if (!Number.isInteger(pid) || pid < -0x80000000 || pid > 0x7fffffff) {
        return `Invalid process ID: ${args[0]}`;
    }
    console.error("WARNING: Frida hangs when signal is sent. But at least the process doesnt continue");
    _kill!(pid, signum);
    return "";
}

export function resolveSignal(arg: string): string {
    const signum = signalNumber(arg);
    if (!signum || signum > maxSignal) {
        return `Unknown signal: ${arg}`;
    }
    const name = signalName(signum);
    return /^\d/.test(arg) ? name ?? `${signum}` : `${signum}`;
}
