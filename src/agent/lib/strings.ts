function isPrintable(ch: number) {
    return (ch >= 32 && ch <= 126);
}

function parseOptions(options: any) {
    const opts: any = {
        minLength: 15,
        maxLength: 128,
        filter: false,
        base: new NativePointer(0),
        urls: false,
    };
    if (typeof options === "object") {
        for (const key of Object.keys(options)) {
            opts[key as keyof any] = options[key];
        }
    }
    return opts;
}
export interface StringHit {
    base: NativePointer;
    text: string;
}

export default function parseStrings(
    data: number[],
    options: any,
): StringHit[] {
    const opt = parseOptions(options);
    const strs: StringHit[] = [];
    // offset of the current run of printable chars, -1 when there is none
    let start = -1;
    function flush(end: number) {
        const len = end - start;
        if (start !== -1 && len > opt.minLength && len < opt.maxLength) {
            const text = String.fromCharCode(...data.slice(start, end));
            if (
                (!opt.filter || isValidString(text)) &&
                (!opt.urls || isValidURL(text))
            ) {
                strs.push({ base: opt.base.add(start), text });
            }
        }
        start = -1;
    }
    data.forEach((ch, off) => {
        if (isPrintable(ch)) {
            if (start === -1) {
                start = off;
            }
        } else {
            flush(off);
        }
    });
    flush(data.length);
    return strs;
}

function isValidString(s: string) {
    if (s.indexOf("://") !== -1) {
        return false;
    }
    if (+s) {
        return false;
    }
    const invalidChars = "<\\)?@)>{~}^()=/!-\"*:]%';` $";
    for (const ic of invalidChars) {
        if (s.indexOf(ic) !== -1) {
            return false;
        }
    }
    return true;
}

function isValidURL(s: string) {
    if (s.indexOf("://") === -1) {
        return false;
    }
    const invalidChars = "<\\)?)>{~}^()=!-\"*]'` $";
    for (const ic of invalidChars) {
        if (s.indexOf(ic) !== -1) {
            return false;
        }
    }
    return true;
}
