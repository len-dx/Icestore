from icestore.core import linked

from .ashell import AShellHost, is_ashell
from .base import Host
from .desktop import DesktopHost
from .native import NativeHost


def detect() -> Host:
    if linked.program:
        return NativeHost()
    return AShellHost() if is_ashell() else DesktopHost()
