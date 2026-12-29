"""The C functions inside the native app. Its program gives Python their addresses as the module _icestore_app; tests
load them from a library instead. Each takes bytes and writes its answer into a buffer."""

import ctypes

try:
    import _icestore_app as program
except ImportError:
    program = None

BYTES = (ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t)


class LinkedError(Exception):
    def __init__(self, code: int):
        super().__init__("error %d" % code)
        self.code = code


class Function:
    def __init__(self, name: str, *before, path: str | None = None):
        """`before`: the types of arguments in front of the bytes."""
        kind = ctypes.CFUNCTYPE(ctypes.c_int64, *before, *BYTES)
        if path:
            self._call = kind((name, ctypes.CDLL(path)))
        elif program:
            self._call = kind(getattr(program, name))
        else:
            raise OSError("%s is only in the native app" % name)

    def __call__(self, *before, data: bytes, room: int) -> bytes:
        out = ctypes.create_string_buffer(room)
        n = self._call(*before, data, len(data), out, room)
        if n > room:
            raise LinkedError(-3)
        if n < 0:
            raise LinkedError(n)
        return ctypes.string_at(out, n)
