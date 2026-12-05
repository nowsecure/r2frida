// after 300 ms a new thread starts and names itself "worker427",
// as Android app threads do (named after they start)
const f = (n, r, a) => new NativeFunction(Module.getGlobalExportByName(n), r, a);
const pthreadCreate = f("pthread_create", "int", ["pointer", "pointer", "pointer", "pointer"]);
const pthreadSelf = f("pthread_self", "pointer", []);
const setName = f("pthread_setname_np", "int", ["pointer", "pointer"]);
const name = Memory.allocUtf8String("worker427");
const worker = new NativeCallback(() => {
    setName(pthreadSelf(), name);
    return ptr(0);
}, "pointer", ["pointer"]);
globalThis.keep427 = [worker, name];
setTimeout(() => pthreadCreate(Memory.alloc(8), ptr(0), worker, ptr(0)), 300);