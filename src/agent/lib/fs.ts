import { toByteArray } from "./base64.js";
import path from "path";
import { _close, _dup2, _fstat, _readlink, sym } from "./sys.js";
import { findGlobalExportByName, getGlobalExportByName } from "./utils.js";
import { IOSPathTransform, isiOS } from "./darwin/index.js";
import ObjC from "frida-objc-bridge";

function normalize(x: string): string {
    /* no-op */
    return x;
}

const { platform, pointerSize } = Process;
let fs: any | null = null;
let Gcwd = "/";
const direntSpecs = {
    "linux-32": {
        d_name: [11, "Utf8String"],
        d_type: [10, "U8"],
    },
    "linux-64": {
        d_name: [19, "Utf8String"],
        d_type: [18, "U8"],
    },
    "darwin-64": {
        d_name: [21, "Utf8String"],
        d_type: [20, "U8"],
    },
};
const statSpecs = {
    "linux-32": {
        size: [44, "S32"],
        mtime: [36, "S32"],
    },
    "linux-64": {
        size: [48, "S64"],
        mtime: [88, "S64"],
    },
    "darwin-64": {
        size: [96, "S64"],
        mtime: [48, "S64"],
    },
};
const statxSpecs = {
    "linux-64": {
        size: [40, "S64"],
        mtime: [48, "S64"],
    },
};
const STATX_SIZE = 0x200;
const direntSpec = (direntSpecs as any)[`${platform}-${pointerSize * 8}`];
const statSpec = (statSpecs as any)[`${platform}-${pointerSize * 8}`] || null;
const statxSpec = (statxSpecs as any)[`${platform}-${pointerSize * 8}`] || null;

export function fsList(args: string[]): string {
    return _ls(args[0] || Gcwd);
}

export function fsListJson(args: string[]): any[] {
    if (fs === null) {
        fs = new FridaFS();
    }
    return fs.lsj(_debase(args[0] || Gcwd));
}

export function fsGet(args: string[]): string {
    return _cat(args[0] || "", "*", +args[1] || 0, +args[2] || 0);
}

export function fsCat(args: string[]): string {
    return _cat(args[0] || "");
}

export function fsOpen(args: string[]): string {
    return _open(args[0] || Gcwd);
}

export function chDir(args: string[]): string {
    const _chdir = sym("chdir", "int", ["pointer"]);
    if (_chdir && args.length > 0) {
        const arg = Memory.allocUtf8String(args[0]);
        _chdir(arg);
        getCwd(); // update Gcwd
    }
    return "";
}

export function getCwd(): string {
    const _getcwd: any | null = sym(
        Process.platform === "windows" ? "_getcwd" : "getcwd",
        "pointer",
        ["pointer", "int"],
    );
    if (_getcwd) {
        const PATH_MAX = 4096;
        const buf = Memory.alloc(PATH_MAX);
        if (!buf.isNull()) {
            const ptr = _getcwd(buf, PATH_MAX);
            const str = ptr.readCString();
            Gcwd = str;
            return str;
        }
    }
    return "";
}

export function _ls(srcPath: string): string {
    if (fs === null) {
        fs = new FridaFS();
    }
    return fs.ls(_debase(srcPath));
}

export function _cat(
    srcPath: string,
    mode?: string,
    offset?: number,
    size?: number,
): string {
    if (fs === null) {
        fs = new FridaFS();
    }
    return fs.cat(_debase(srcPath), mode, offset, size);
}

export function _open(srcPath: string): string {
    if (fs === null) {
        fs = new FridaFS();
    }
    return fs.open(_debase(srcPath));
}

export function transformVirtualPath(srcPath: string): string {
    if (fs === null) {
        fs = new FridaFS();
    }
    return fs.transformVirtualPath(normalize(srcPath));
}

export function exist(srcPath: string): boolean {
    if (fs === null) {
        fs = new FridaFS();
    }
    return fs.exist(_debase(srcPath));
}

export class FridaFS {
    _posixApi: any | null;
    _entryTypes: any | null;
    _excludeSet: any | null;
    constructor() {
        this._posixApi = null;
        this._entryTypes = null;
        this._excludeSet = new Set([".", ".."]);
        this._transform = null;
    }

    exist(srcPath: string): boolean {
        return this.posixApi.getFileSize(srcPath) >= 0;
    }

    lsj(srcPath: string): any[] {
        const result = [];
        const actualPath = this.transform.toActual(srcPath);
        if (actualPath !== null) {
            const entryBuf = Memory.alloc(Process.pageSize);
            const resultPtr = Memory.alloc(Process.pointerSize);
            const dir = this.posixApi.opendir(actualPath);
            if (dir === null) {
                return [];
            }
            let entry;
            while (
                (entry = this.posixApi.readdir(dir, entryBuf, resultPtr)) !==
                    null
            ) {
                if (!this._excludeSet.has(entry.name)) {
                    const fullPath = path.join(actualPath, entry.name);
                    result.push({
                        name: entry.name,
                        type: this._getEntryTypeString(entry.type),
                        size: this.posixApi.getFileSize(fullPath),
                        timestamp: this.posixApi.getModificationTime(fullPath),
                    });
                }
            }
            this.posixApi.closedir(dir);
        } else {
            const virtualDir = this.transform.getVirtualDir(srcPath);
            for (const entry of virtualDir) {
                result.push({
                    name: entry.name,
                    type: "directory",
                    size: 0,
                    timestamp: 0,
                });
            }
        }
        return result;
    }

    ls(srcPath: string): string {
        const result = [];
        const actualPath = this.transform.toActual(srcPath);
        if (actualPath !== null) {
            const entryBuf = Memory.alloc(Process.pageSize);
            const resultPtr = Memory.alloc(Process.pointerSize);
            const dir = this.posixApi.opendir(actualPath);
            if (dir === null) {
                return "";
            }
            let entry;
            while (
                (entry = this.posixApi.readdir(dir, entryBuf, resultPtr)) !==
                    null
            ) {
                if (!this._excludeSet.has(entry.name)) {
                    // result.push(`${this._getEntryType(entry.type)} ${entry.name}`);
                    result.push(
                        [this._getEntryType(entry.type), entry.name].join(" "),
                    );
                }
            }
            this.posixApi.closedir(dir);
        } else {
            const virtualDir = this.transform.getVirtualDir(srcPath);
            for (const entry of virtualDir) {
                result.push(`d ${entry.name}`);
            }
        }
        return result.join("\n");
    }

    cat(
        srcPath: string,
        mode?: string | null,
        offset?: number | null,
        size?: number | null,
    ): string {
        const actualPath = this.transform.toActual(srcPath);
        if (actualPath !== null) {
            const fileSize = this.posixApi.getFileSize(actualPath);
            if (fileSize < 0) {
                console.log(`ERROR: cannot stat ${actualPath}`);
                return "";
            }
            mode ??= "";
            offset ??= 0;
            size ??= fileSize;
            if (size < 0) {
                console.log(`ERROR: invalid size ${size}`);
                return "";
            }
            const allowShortRead = size === 0;
            if (allowShortRead) {
                size = 1024 * 32;
            }
            if (size > 1024 * 4096) {
                console.log(
                    "ERROR: file chunk is too big. (" + size + " bytes)",
                );
                return "";
            }
            const buf = Memory.alloc(size);
            const f = this.posixApi.fopen(actualPath, "rb");
            if (f === null || f.isNull()) {
                console.log(`ERROR: cannot open ${actualPath}`);
                return "";
            }
            if (offset > 0) {
                this.posixApi.fseek(f, offset, 0);
            }
            const bytesRead = this.posixApi.fread(buf, 1, size, f);
            this.posixApi.fclose(f);
            if (
                bytesRead === null ||
                (!allowShortRead && bytesRead !== size)
            ) {
                console.log(
                    `ERROR: reading ${actualPath} ${bytesRead} vs ${size}`,
                );
                return "";
            }
            const format = (mode === "*") ? "hex" : "utf8";
            return encodeBuf(buf, bytesRead, format);
        }
        console.log("ERROR: no path " + srcPath);
        return "";
    }

    open(srcPath: string): string {
        const actualPath = this.transform.toActual(srcPath);
        if (actualPath !== null) {
            const size = this.posixApi.getFileSize(actualPath);
            if (size < 0) {
                console.log(`ERROR: cannot stat ${actualPath}`);
                return "";
            }
            return `${size}`;
        }
        return "";
    }

    transformVirtualPath(srcPath: string): string {
        for (const vPrefix of this.transform._mappedPrefixes) {
            const index = srcPath.indexOf(vPrefix);
            if (index >= 0) {
                srcPath = srcPath.slice(index);
                break;
            }
        }
        const actualPath = this.transform.toActual(srcPath);
        if (actualPath !== null) {
            return actualPath;
        }
        return srcPath;
    }
    _transform: any | null;
    get transform(): PathTransform {
        if (this._transform === null) {
            if (isiOS()) {
                this._transform = new IOSPathTransform();
            } else {
                this._transform = new NULLTransform();
            }
        }
        return this._transform;
    }

    get posixApi(): PosixFSApi {
        if (this._posixApi === null) {
            this._posixApi = new PosixFSApi();
        }
        return this._posixApi;
    }

    _getEntryType(entry: number): string {
        if (this._entryTypes === null) {
            this._entryTypes = {
                0: "?",
                1: "p",
                2: "c",
                4: "d",
                6: "b",
                8: "f",
                10: "l",
                12: "s",
                14: "w", // DT_WHT - (W)hat the (H)ell is (T)his
            };
        }
        const result = this._entryTypes[entry];
        if (result === undefined) {
            return "?";
        }
        return result;
    }

    _getEntryTypeString(entry: number): string {
        const type = this._getEntryType(entry);
        switch (type) {
            case "d":
                return "directory";
            case "f":
                return "file";
            case "l":
                return "symlink";
            case "c":
                return "char";
            case "b":
                return "block";
            case "s":
                return "socket";
            case "p":
                return "pipe";
            default:
                return "unknown";
        }
    }
}

export class PathTransform {
    _virtualDirs: any;
    _mappedPrefixes: any;
    constructor() {
        this._virtualDirs = {};
        this._mappedPrefixes = [];
    }

    toActual(virtualPath: string): string | null {
        for (const vPrefix of this._mappedPrefixes) {
            if (virtualPath.indexOf(vPrefix) === 0) {
                const replacement = this._virtualDirs[vPrefix];
                return virtualPath.replace(vPrefix, replacement);
            }
        }
        if (this._virtualDirs[virtualPath] !== undefined) {
            // directory that only exists in the virtual tree
            return null;
        }
        return virtualPath;
    }

    getVirtualDir(virtualPath: string): DirEnt[] {
        const result = this._virtualDirs[virtualPath];
        if (result === undefined) {
            return [];
        }
        return result;
    }
}

export class NULLTransform extends PathTransform {
    toActual(virtualPath: string) {
        return virtualPath;
    }
}

export class VirtualEnt {
    name: string;
    actualPath: string | null;
    subEnts: VirtualEnt[];

    constructor(name: string, actualPath: string | null = null) {
        this.name = name;
        this.actualPath = actualPath;
        this.subEnts = [];
    }

    addSub(ent: VirtualEnt): void {
        this.subEnts.push(ent);
    }

    hasActualPath(): boolean {
        return this.actualPath !== null;
    }
}

export class PosixFSApi {
    _api: Record<string, NativeFunction<any, any> | null> | null;

    constructor() {
        this._api = null;
    }

    get api(): Record<string, NativeFunction<any, any> | null> {
        if (this._api === null) {
            const exports = resolveExports([
                "opendir",
                "readdir_r",
                "closedir",
                "fopen",
                "fclose",
                "fread",
                "fseek",
            ]);
            const available = Object.keys(exports).filter((name) =>
                exports[name] === null
            ).length === 0;
            if (!available) {
                throw new Error("ERROR: is this a POSIX system?");
            }
            this._api = {
                opendir: new NativeFunction(exports.opendir, "pointer", [
                    "pointer",
                ]),
                readdir: new NativeFunction(exports.readdir_r, "int", [
                    "pointer",
                    "pointer",
                    "pointer",
                ]),
                closedir: new NativeFunction(exports.closedir, "int", [
                    "pointer",
                ]),
                fopen: new NativeFunction(exports.fopen, "pointer", [
                    "pointer",
                    "pointer",
                ]),
                fclose: new NativeFunction(exports.fclose, "int", ["pointer"]),
                fread: new NativeFunction(exports.fread, "int", [
                    "pointer",
                    "int",
                    "int",
                    "pointer",
                ]),
                fseek: new NativeFunction(exports.fseek, "int", [
                    "pointer",
                    "int",
                    "int",
                ]),
                stat: null,
                statx: null,
            };
            const stats = findExports(["stat", "stat64", "statx"]);
            const stat = stats.stat64 || stats.stat;
            const { statx } = stats;
            if (stat !== null) {
                this._api.stat = new NativeFunction(stat, "int", [
                    "pointer",
                    "pointer",
                ]);
            } else if (statx !== null) {
                this._api.statx = new NativeFunction(statx, "int", [
                    "int",
                    "pointer",
                    "int",
                    "int",
                    "pointer",
                ]);
            }
        }
        return this._api;
    }

    opendir(srcPath: string): NativePointer | null {
        if (this.api.opendir === null) {
            return null;
        }
        const result = this.api.opendir(Memory.allocUtf8String(srcPath));
        if (result.isNull()) {
            return null;
        }
        return result;
    }

    readdir(
        dir: NativePointer,
        entryBuf: NativePointer,
        resultPtr: NativePointer,
    ): DirEnt | null {
        if (this.api.readdir === null) {
            return null;
        }
        this.api.readdir(dir, entryBuf, resultPtr);
        const result = resultPtr.readPointer();
        if (result.isNull()) {
            return null;
        }
        return new DirEnt(result);
    }

    closedir(dir: NativePointer): number | null {
        if (this.api.closedir === null) {
            return null;
        }
        return this.api.closedir(dir);
    }

    fopen(srcPath: string, mode: string): NativePointer | null {
        if (this.api.fopen === null) {
            return null;
        }
        return this.api.fopen(
            Memory.allocUtf8String(srcPath),
            Memory.allocUtf8String(mode),
        );
    }

    fclose(f: NativePointer): number | null {
        if (this.api.fclose === null) {
            return null;
        }
        return this.api.fclose(f);
    }

    fread(
        buf: NativePointer,
        size: number,
        nitems: number,
        f: NativePointer,
    ): number | null {
        if (this.api.fread === null) {
            return null;
        }
        return this.api.fread(buf, size, nitems, f);
    }

    fseek(f: NativePointer, offset: number, whence: number): number | null {
        if (this.api.fseek === null) {
            return null;
        }
        return this.api.fseek(f, offset, whence);
    }

    getModificationTime(srcPath: string): number {
        const statPtr = Memory.alloc(Process.pageSize);
        const pathStr = Memory.allocUtf8String(srcPath);
        if (this.api.stat !== null) {
            const res = this.api.stat(pathStr, statPtr);
            if (res === -1) {
                return -1;
            }
            return readStatField(statPtr, "mtime");
        } else if (this.api.statx) {
            const res = this.api.statx(0, pathStr, 0, STATX_SIZE, statPtr);
            if (res === -1) {
                return -1;
            }
            return readStatxField(statPtr, "mtime");
        }
        throw new Error("No stat function found");
    }

    getFileSize(srcPath: string): number {
        const statPtr = Memory.alloc(Process.pageSize);
        const pathStr = Memory.allocUtf8String(srcPath);
        if (this.api.stat !== null) {
            const res = this.api.stat(pathStr, statPtr);
            if (res === -1) {
                return -1;
            }
            return readStatField(statPtr, "size");
        } else if (this.api.statx) {
            const res = this.api.statx(0, pathStr, 0, STATX_SIZE, statPtr);
            if (res === -1) {
                return -1;
            }
            return readStatxField(statPtr, "size");
        }
        throw new Error("No stat function found");
    }
}

class DirEnt {
    type: number;
    name: string;
    constructor(dirEntPtr: NativePointer) {
        this.type = readDirentField(dirEntPtr, "d_type") as number;
        this.name = readDirentField(dirEntPtr, "d_name") as string;
    }
}

function readMemoryField(
    entry: NativePointer,
    offset: number,
    type: string,
): number | string {
    let value: any;
    switch (type) {
        case "Utf8String":
            value = entry.add(offset).readUtf8String();
            break;
        case "U8":
            value = entry.add(offset).readU8();
            break;
        case "S32":
            value = entry.add(offset).readS32();
            break;
        case "S64":
            value = entry.add(offset).readS64();
            break;
        default:
            throw new Error("Unknown type: " + type);
    }
    if (value instanceof Int64 || value instanceof UInt64) {
        return value.valueOf();
    }
    return value;
}

function readDirentField(entry: NativePointer, name: string): number | string {
    const [offset, type] = direntSpec[name];
    return readMemoryField(entry, offset, type);
}

function readStatField(entry: NativePointer, name: string): number {
    const [offset, type] = statSpec[name];
    return readMemoryField(entry, offset, type) as number;
}

function readStatxField(entry: NativePointer, name: string): number {
    const [offset, type] = statxSpec[name];
    return readMemoryField(entry, offset, type) as number;
}

export function resolveExports(names: string[]): Record<string, NativePointer> {
    return names.reduce(
        (exports: Record<string, NativePointer>, name: string) => {
            exports[name] = getGlobalExportByName(name);
            return exports;
        },
        {},
    );
}

export function findExports(
    names: string[],
): Record<string, NativePointer | null> {
    return names.reduce(
        (exports: Record<string, NativePointer | null>, name: string) => {
            exports[name] = findGlobalExportByName(name);
            return exports;
        },
        {},
    );
}

export function flatify(result: any, vEnt: VirtualEnt, rootPath = ""): void {
    const myPath: string = normalize(path.join(rootPath, vEnt.name));
    if (vEnt.hasActualPath()) {
        result[myPath] = vEnt.actualPath;
    } else {
        result[myPath] = vEnt.subEnts;
    }
    for (const sub of vEnt.subEnts) {
        flatify(result, sub, myPath);
    }
}

export function nsArrayMap(
    array: ObjC.Object,
    callback: (value: any) => string,
): string[] {
    const result = [];
    const count = array.count().valueOf();
    for (let index = 0; index !== count; index++) {
        result.push(callback(array.objectAtIndex_(index)));
    }
    return result;
}

export function encodeBuf(
    buf: NativePointer,
    size: number,
    encoding: string,
): string {
    if (encoding !== "hex") {
        return buf.readCString(size) || "";
    }
    const result = [];
    for (let i = 0; i < size; i++) {
        const val = buf.add(i).readU8();
        const valHex = val.toString(16);
        if (valHex.length < 2) {
            result.push(`0${valHex}`);
        } else {
            result.push(valHex);
        }
    }
    return result.join("");
}

export function listFileDescriptors(args: string[]): string {
    if (args.length > 0) {
        // dd [fd] [newfd] returns the result of dup2
        return String(listFileDescriptorsJson(args));
    }
    return listFileDescriptorsJson(args).map((item: string[]) => {
        return item[0] + " " + item[1];
    }).join("\n");
}

export function listFileDescriptorsJson(args: string[]): string[][] {
    const PATH_MAX = 4096;
    const DARWIN_MAXPATHLEN = 1024;
    const F_GETPATH = 50;
    const fcntlAddress = Process.platform === "darwin"
        ? findGlobalExportByName("fcntl")
        : null;
    const fcntl = fcntlAddress === null
        ? null
        : new NativeFunction(fcntlAddress, "int", [
            "int",
            "int",
            "...",
            "pointer",
        ]);

    function getFdName(fd: number): string {
        if (_readlink && Process.platform === "linux") {
            const fdPath = path.join("/proc", "" + Process.id, "fd", "" + fd);
            const buffer = Memory.alloc(PATH_MAX);
            const source = Memory.alloc(PATH_MAX);
            source.writeUtf8String(fdPath);
            buffer.writeUtf8String("");
            if (_readlink(source, buffer, PATH_MAX) !== -1) {
                return buffer.readUtf8String() || "";
            }
            return "";
        }
        if (fcntl !== null) {
            const buffer = Memory.alloc(DARWIN_MAXPATHLEN);
            if (fcntl(fd, F_GETPATH, buffer) === 0) {
                return buffer.readUtf8String() || "";
            }
        }
        return "";
    }
    if (args.length === 0) {
        const statBuf = Memory.alloc(Process.pageSize);
        const fds: number[] = [];
        for (let i = 0; i < 1024; i++) {
            if (_fstat!(i, statBuf) === 0) {
                fds.push(i);
            }
        }
        return fds.map((fd) => {
            return [fd.toString(), getFdName(fd)];
        });
    } else {
        const rc = _dup2!(+args[0], +args[1]);
        return rc;
    }
}

export function closeFileDescriptors(args: string[]): string {
    if (args.length === 0) {
        return "Please, provide a file descriptor";
    }
    if (_close === null) {
        return "_close is null";
    }
    return _close(+args[0]).toString();
}

function _debase(a: string): string {
    if (a.startsWith("base64:")) {
        try {
            const data = toByteArray(a.slice(7));
            a = String.fromCharCode.apply(null, data as any);
        } catch (e) {
            // invalid base64
        }
    }
    return normalize(a);
}

export default {};
