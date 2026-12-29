"""What can go wrong with Apple. The text is meant for the user; `code` is Apple's number."""

from icestore.core.tasks import UserError


class AppleError(UserError):
    def __init__(self, code: int, text: str, action: str | None = "log"):
        super().__init__(text, action)
        self.code = code


class WrongPassword(AppleError):
    pass


class WrongCode(AppleError):
    pass


class IdentityRefused(AppleError):
    """Apple does not believe the invented Mac. It says nothing about the Apple ID."""


class Throttled(AppleError):
    def __init__(self, retry_after: int | None = None):
        wait = "about %d minutes" % max(1, round(retry_after / 60)) if retry_after else "an hour"
        super().__init__(429, "Apple asks to slow down. Wait %s, then try again. Trying earlier can make it longer."
                         % wait, None)
        self.retry_after = retry_after


class SessionEnded(AppleError):
    def __init__(self, code: int = 0, text: str = ""):
        super().__init__(code, "Apple ended the saved sign-in. Sign in again in Settings." +
                         (" (%s)" % text if text else ""), "signin")


class HeaderBug(AppleError):
    """Apple does not accept how Icestore presents itself. Trying again cannot help."""


class PortalError(AppleError):
    pass


def service_error(code: int, text: str) -> AppleError:
    """The error for a number the sign-in service gave."""
    said = "%d%s" % (code, ", " + text if text else "")
    if code in (-20101, -22406):
        return WrongPassword(code, "The Apple ID or password is wrong. If you are sure they are right, Apple may be "
                                   "limiting sign-ins; wait an hour. (%s)" % said, None)
    if code == -20209:
        return AppleError(code, "Apple has locked this Apple ID. Unlock it at iforgot.apple.com, then try again.", None)
    if code in (-29004, -80045, -80046, -23782):
        return IdentityRefused(code, "Apple does not accept this device's Anisette data. Your Apple ID is fine. Try "
                                     "again later, or choose an Anisette server in Settings. (%s)" % said)
    if code in (-22410, -20970):
        return HeaderBug(code, "Apple refused the sign-in before looking at the password. Check the e-mail address; "
                               "if it is right, Icestore needs an update. (%s)" % said)
    if code == -21669:
        return WrongCode(code, "That code is wrong.", None)
    return AppleError(code, "Apple refused the sign-in. (%s)" % said)
