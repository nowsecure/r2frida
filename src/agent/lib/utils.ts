import { SwiftAvailable } from "./darwin/swift.js";
import { r2frida } from "../plugin.js";
import ObjC from "frida-objc-bridge";

declare let Swift: any;

const minPrintable = " ".charCodeAt(0);
const maxPrintable = "~".charCodeAt(0);
let globalSymCounter = 0;

// wrap the flag commands in the symbols flagspace, nothing if there are none
export function symbolsFlagspace(flags: string[]): string {
    return flags.length === 0 ? "" : ["fs+symbols", ...flags, "fs-"].join("\n");
}

const flagSpecialChars = /[\^/\\`+\-${}~|*,;:"'#@&<> ()[\]!?%]/g;
// eslint-disable-next-line no-control-regex
const flagControlChars = /[\x00-\x1F\x7F]/g;

export function sanitizeString(str: string): string {
    if (!str) {
        globalSymCounter++;
        return "noname." + globalSymCounter;
    }
    return str.replace(flagSpecialChars, "_").replace(flagControlChars, "");
}

export function wrapStanza(name: string, stanza: any) {
    return {
        name: name,
        stanza: stanza,
    };
}

export function hexPtr(p: UInt64 | any): string {
    if (p instanceof UInt64) {
        return `0x${p.toString(16)}`;
    }
    return p.toString();
}

export function ptrMax(a: NativePointer, b: NativePointer): NativePointer {
    return a.compare(b) > 0 ? a : b;
}

export function ptrMin(a: NativePointer, b: NativePointer): NativePointer {
    return a.compare(b) < 0 ? a : b;
}

export function toHexPairs(raw: string | any) {
    const isString = typeof raw === "string";
    const pairs = [];
    for (let i = 0; i !== raw.length; i += 1) {
        const code = (isString ? raw.charCodeAt(i) : raw[i]) & 0xff;
        const h = code.toString(16);
        pairs.push((h.length === 2) ? h : `0${h}`);
    }
    return pairs.join(" ");
}

export function toWidePairs(raw: string): string {
    const pairs = [];
    for (let i = 0; i !== raw.length; i += 1) {
        const code = raw.charCodeAt(i) & 0xff;
        const h = code.toString(16);
        pairs.push((h.length === 2) ? h : `0${h}`);
        pairs.push("00");
    }
    return pairs.join(" ");
}

export function normHexPairs(raw: string): string | null {
    const norm = raw.replace(/ /g, "");
    if (_isHex(norm)) {
        return _toPairs(norm.replace(/\./g, "?"));
    }
    return null;
}

export function filterPrintable(arr: any) {
    const u8arr = new Uint8Array(arr);
    const printable = [];
    for (let i = 0; i !== u8arr.length; i += 1) {
        const c = u8arr[i];
        if (c === 0) {
            break;
        }
        if (c >= minPrintable && c <= maxPrintable) {
            printable.push(String.fromCharCode(c));
        }
    }
    return printable.join("");
}

export function byteArrayToHex(arr: any) {
    const u8arr = new Uint8Array(arr);
    const hexs = [];
    for (let i = 0; i !== u8arr.length; i += 1) {
        const h = u8arr[i].toString(16);
        hexs.push((h.length === 2) ? h : `0${h}`);
    }
    return hexs.join("");
}

export function renderEndian(
    value: NativePointer,
    bigEndian: boolean,
    width: number,
): number[] {
    const bytes: number[] = [];
    for (let i = 0; i < width; i++) {
        const shift = bigEndian ? width - i - 1 : i;
        bytes.push(value.shr(shift * 8).and(0xff).toInt32());
    }
    return bytes;
}

export function padString(text: string, length: number) {
    const rest = length - text.length + 1;
    const pad = (rest > 0) ? Array(rest).join(" ") : "";
    return text + pad;
}

export function padPointer(value: string | NativePointer) {
    if (value.toString().indexOf("ArrayBuffer") !== -1) {
        value = arrayBufferToHex(value).toString();
    }
    let result = (new NativePointer(value)).toString(16);
    const paddedLength = 2 * Process.pointerSize;
    while (result.length < paddedLength) {
        result = "0" + result;
    }
    return "0x" + result;
}

function _toPairs(hex: string): string | null {
    if ((hex.length % 2) !== 0) {
        return null;
        // throw new Error('Odd-length string');
    }
    const pairs: string[] = [];
    for (let i = 0; i !== hex.length; i += 2) {
        pairs.push(hex.substring(i, i + 2));
    }
    return pairs.join(" ").toLowerCase();
}

function _isHex(raw: any) {
    const hexSet = new Set(Array.from("abcdefABCDEF0123456789?."));
    const inSet = new Set(Array.from(raw));
    for (const h of hexSet) {
        inSet.delete(h);
    }
    return inSet.size === 0;
}

export function trunc4k(x: NativePointer) {
    return x.and(ptr("0xfff").not());
}

export function rwxstr(x: number): string {
    let str = "";
    str += (x & 4) ? "r" : "-";
    str += (x & 2) ? "w" : "-";
    str += (x & 1) ? "x" : "-";
    return str;
}

export function rwxint(x: string): number {
    const ops = ["---", "--x", "-w-", "-wx", "r--", "r-x", "rw-", "rwx"];
    return ops.indexOf(x);
}

// unresolved names return ptr(0), never null: check them with isNull()
export function getPtr(p: any): NativePointer {
    if (typeof p === "string") {
        p = p.trim();
    }
    if (!p || p === "$$") {
        return ptr(r2frida.offset);
    }
    if (p.startsWith("swift:")) {
        if (!SwiftAvailable()) {
            return ptr(0);
        }
        // swift:CLASSNAME.method
        const km = p.substring(6).split(".");
        if (km.length !== 2) {
            return ptr(0);
        }
        const klass = km[0];
        const method = km[1];
        if (!Swift.classes[klass]) {
            console.error("Missing class " + klass);
            return ptr(0);
        }
        const klassDefinition = Swift.classes[klass];
        let targetAddress = ptr(0);
        for (const kd of klassDefinition.$methods) {
            if (method === kd.name) {
                targetAddress = kd.address;
            }
        }
        return targetAddress;
    }
    if (p.startsWith("java:")) {
        return p;
    }
    if (p.startsWith("objc:")) {
        const hatSign = p.indexOf("^") !== -1;
        if (hatSign) {
            p = p.replace("^", "");
        }
        const endsWith = p.endsWith("$");
        if (endsWith) {
            p = p.substring(0, p.length - 1);
        }
        p = p.substring(5);
        let dot = p.indexOf(".");
        if (dot === -1) {
            dot = p.indexOf(":");
            if (dot === -1) {
                throw new Error(
                    "r2frida's ObjC class syntax is: objc:CLASSNAME.METHOD",
                );
            }
        }
        const kv0 = p.substring(0, dot);
        const kv1 = p.substring(dot + 1);
        const klass = ObjC.classes[kv0];
        if (klass === undefined) {
            throw new Error("Class " + kv0 + " not found");
        }
        let found = null;
        let firstFail = false;
        let oldMethodName = null;
        for (const methodName of klass.$ownMethods) {
            const method = klass[methodName];
            if (methodName.indexOf(kv1) !== -1) {
                if (hatSign && !methodName.substring(2).startsWith(kv1)) {
                    continue;
                }
                if (endsWith && !methodName.endsWith(kv1)) {
                    continue;
                }
                if (found) {
                    if (!firstFail) {
                        console.error(found.implementation, oldMethodName);
                        firstFail = true;
                    }
                    console.error(method.implementation, methodName);
                }
                found = method;
                oldMethodName = methodName;
            }
        }
        if (firstFail) {
            return ptr(0);
        }
        return found ? found.implementation : ptr(0);
    }
    try {
        if (p.substring(0, 2) === "0x") {
            return ptr(p);
        }
    } catch (e) {
        // console.error(e);
    }
    const res = findGlobalExportByName(p);
    return (res === null) ? ptr(0) : res;
}

export function tokenizeArgs(input: string): string[] {
    const args: string[] = [];
    let cursor = 0;
    while (cursor < input.length) {
        if (input[cursor].trim() === "") {
            cursor++;
            continue;
        }

        const start = cursor;
        if (input[cursor] === '"') {
            cursor++;
            while (cursor < input.length && input[cursor] !== '"') {
                cursor += input[cursor] === "\\" ? 2 : 1;
            }
            if (cursor >= input.length) {
                throw new Error("Unterminated quoted argument");
            }
            cursor++;
            if (cursor < input.length && input[cursor].trim() !== "") {
                throw new Error("Expected whitespace after quoted argument");
            }
        } else {
            while (cursor < input.length && input[cursor].trim() !== "") {
                cursor++;
            }
        }
        args.push(input.slice(start, cursor));
    }
    return args;
}

export function autoType(args: string[]) {
    const nfArgs = [];
    const nfArgsData = [];
    // push arguments
    for (let i = 0; i < args.length; i++) {
        if (args[i].substring(0, 2) === "0x") {
            nfArgs.push("pointer");
            nfArgsData.push(ptr(args[i]));
        } else if (args[i][0] === '"') {
            nfArgs.push("pointer");
            const str = args[i].substring(1, args[i].length - 1);
            const buf = Memory.allocUtf8String(str.replace(/\\n/g, "\n"));
            nfArgsData.push(buf);
        } else if (args[i].endsWith("f")) {
            nfArgs.push("float");
            nfArgsData.push(parseFloat(args[i]));
        } else if (args[i].endsWith("F")) {
            nfArgs.push("double");
            nfArgsData.push(parseFloat(args[i]));
        } else if (+args[i] > 0 || args[i] === "0") {
            nfArgs.push("int");
            nfArgsData.push(+args[i]);
        } else {
            nfArgs.push("pointer");
            const address = getExportByName(args[i]);
            nfArgsData.push(address);
        }
    }
    return [nfArgs, nfArgsData];
}

export function requireFridaVersion(
    major: number,
    minor: number,
    patch: number,
) {
    const required = [major, minor, patch];
    const actualVersion = r2frida.getFridaVersion();
    const parsedVersion = /^(\d+)\.(\d+)\.(\d+)/.exec(actualVersion);
    if (parsedVersion === null) {
        return;
    }
    const actual = parsedVersion.slice(1).map((x: string) => Number(x));
    for (let i = 0; i < required.length; i++) {
        if (actual[i] > required[i]) {
            return;
        }
        if (actual[i] < required[i]) {
            throw new Error(
                `Frida v${major}.${minor}.${patch} or higher required for this (you have v${actualVersion}).`,
            );
        }
    }
}

export function arrayBufferToHex(arrayBuffer: any) {
    if (
        typeof arrayBuffer !== "object" || arrayBuffer === null ||
        typeof arrayBuffer.byteLength !== "number"
    ) {
        throw new TypeError("Expected input to be an ArrayBuffer");
    }
    const view = new Uint8Array(arrayBuffer);
    let result = "";
    let value;
    for (let i = 0; i < view.length; i++) {
        value = view[i].toString(16);
        result += value.length === 1 ? "0" + value : value;
    }
    return result;
}

export function belongsTo(modules: any[], addr: NativePointer) {
    return modules.filter((m) =>
        addr.compare(m.vmaddr) >= 0 && addr.compare(m.vmaddr.add(m.vmsize)) < 0
    );
}

export function Hexdump(lenstr: number): string {
    const len = +lenstr || 32;
    try {
        const ptroff = ptr(r2frida.offset);
        const options: HexdumpOptions = {
            // offset: global.r2frida.offset,
            length: len,
        };
        const dump = hexdump(ptroff, options);
        return dump.split(/\n/g).map((x) => {
            if (+x[0] > 0) {
                return "0x" + x;
            }
            return "  " + x;
        }).join("\n");
    } catch (e: any) {
        return "Cannot read memory";
    }
}

export function getGlobalExportByName(name: string): NativePointer {
    return Module.getGlobalExportByName(name);
}

export function findGlobalExportByName(name: string): NativePointer | null {
    return Module.findGlobalExportByName(name);
}

export function findExportByName(name: string): NativePointer | null {
    let addr = findGlobalExportByName(name);
    if (addr !== null) {
        return addr;
    }
    for (const m of Process.enumerateModules()) {
        addr = m.findExportByName(name);
        if (addr !== null) {
            return addr;
        }
    }
    return null;
}

export function getExportByName(name: string): NativePointer {
    const addr = findExportByName(name);
    if (addr === null) {
        throw new Error(`unable to find export '${name}'`);
    }
    return addr;
}

export default {
    Hexdump,
};
