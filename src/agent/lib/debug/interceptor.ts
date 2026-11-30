import { traceEmit } from "../../../agent/log.js";
import config from "../../config.js";
import {
    interceptFunRetJava,
    interceptRetJava,
    parseTargetJavaExpression,
} from "../java/index.js";
import { getPtr } from "../utils.js";
import { clearSignalTrace } from "./signals.js";

// undo functions of the hooks installed by di and dif
const hooks = new Map<string, () => void>();

function _unhook(key: string): void {
    hooks.get(key)?.();
    hooks.delete(key);
}

// replace the previous hook of the same kind at the same address
function _setHook(key: string, undo: () => void): void {
    _unhook(key);
    hooks.set(key, undo);
}

function interceptHelp(args: string[]): string {
    return "Usage: di[0,1,-1,s,v] [addr] : intercept function method and replace the return value.\n" +
        "di0 0x808080  # when program calls this address, the original function is not called, then return value is replaced.\n" +
        "div java:org.ex.class.method  # when program calls this address, the original function is not called and no value is returned.\n";
}

function interceptFunHelp(args: string[]): string {
    return "Usage: dif[0,1,-1,s] [addr] [str] [param_types]: intercepts function method, call it, and replace the return value.\n" +
        "dif0 0x808080  # when program calls this address, the original function is called, then return value is replaced.\n" +
        "dif0 java:com.example.MainActivity.method1 int,java.lang.String  # Only with JVM methods. You need to define param_types when overload a Java method.\n" +
        "dis 0x808080 str  #.\n";
}

export function interceptRetString(args: string[]) {
    return _interceptRet(args[0], args[1], true);
}

export function interceptRetFalse(args: string[]) {
    return _interceptRet(args[0], false);
}

export function interceptRetTrue(args: string[]) {
    return _interceptRet(args[0], true);
}

export function interceptRet0(args: string[]) {
    return _interceptRet(args[0], 0);
}

export function interceptRet1(args: string[]) {
    return _interceptRet(args[0], 1);
}

export function interceptRetInt(args: string[]) {
    return _interceptRet(args[0], args[1]);
}

export function interceptRet_1(args: string[]) {
    return _interceptRet(args[0], -1);
}

export function interceptRetVoid(args: string[]) {
    return _interceptRet(args[0], null);
}

export function interceptFunRetString(args: string[]) {
    return _interceptFunRet(args[0], args[1], args[2], true);
}

export function interceptFunRet0(args: string[]) {
    return _interceptFunRet(args[0], 0, args[1]);
}

export function interceptFunRet1(args: string[]) {
    return _interceptFunRet(args[0], 1, args[1]);
}

export function interceptFunRetInt(args: string[]) {
    return _interceptFunRet(args[0], args[1], args[2]);
}

export function interceptFunRet_1(args: string[]) {
    return _interceptFunRet(args[0], -1, args[1]);
}

type RetValue = string | number | boolean | null;

// value returned by the hooked function, computed once outside the hook
function _retPointer(value: RetValue, asString: boolean): NativePointer {
    if (asString) {
        return Memory.allocUtf8String(String(value));
    }
    if (value === null || value === false) {
        return ptr(0);
    }
    if (value === true) {
        return ptr(1);
    }
    return ptr(value);
}

function _interceptRet(target: string, value: RetValue, asString = false) {
    if (target.startsWith("java:")) {
        try {
            const javaTarget = parseTargetJavaExpression(target);
            return interceptRetJava(javaTarget[0], javaTarget[1], value);
        } catch (e: any) {
            return e.message;
        }
    }
    const funcPtr = getPtr(target);
    const ret = _retPointer(value, asString);
    const useCmd = config.getString("hook.usecmd");
    _setHook(`di ${funcPtr}`, () => Interceptor.revert(funcPtr));
    Interceptor.replace(
        funcPtr,
        new NativeCallback(
            function () {
                traceEmit(
                    `Intercept return for ${target.toString()} with ${value}`,
                );
                if (useCmd.length > 0) {
                    console.log("[r2cmd]" + useCmd);
                }
                return ret;
            },
            "pointer",
            ["pointer"],
        ),
    );
    return "";
}

function _interceptFunRet(
    target: string,
    value: string | number,
    paramTypes: string,
    asString = false,
) {
    if (target.startsWith("java:")) {
        const javaTarget = parseTargetJavaExpression(target);
        return interceptFunRetJava(
            javaTarget[0],
            javaTarget[1],
            value,
            paramTypes,
        );
    }
    const p = getPtr(target);
    const ret = _retPointer(value, asString);
    const listener = Interceptor.attach(p, {
        onLeave(retval) {
            traceEmit(
                `Target: ${target.toString()} was called, intercepting return value.`,
            );
            retval.replace(ret);
        },
    });
    _setHook(`dif ${p}`, () => listener.detach());
    return "";
}

export function interceptDetachAll(args: string[]) {
    hooks.forEach((undo) => undo());
    hooks.clear();
    clearSignalTrace();
    Interceptor.detachAll();
    return "Reverted all hooks";
}

export function interceptRevert(args: string[]) {
    if (args.length > 0) {
        const p = getPtr(args[0]);
        _unhook(`di ${p}`);
        _unhook(`dif ${p}`);
        return `Reverted hooks at ${p.toString()}`;
    }
    return "Usage: dir [addr]";
}

export default {
    interceptHelp,
    interceptFunHelp,
    interceptRetString,
    interceptRetFalse,
    interceptRetTrue,
    interceptRet0,
    interceptRet1,
    interceptRetInt,
    interceptRet_1,
    interceptRetVoid,
    interceptFunRetString,
    interceptFunRet0,
    interceptFunRet1,
    interceptFunRetInt,
    interceptFunRet_1,
    interceptDetachAll,
    interceptRevert,
};
