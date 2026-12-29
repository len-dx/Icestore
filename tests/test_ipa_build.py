import plistlib
from zipfile import ZipFile

import pytest

from tools.build_ipa import package


def test_package_rejects_simulator_and_incomplete_device_build(tmp_path):
    bundle = tmp_path / "Icestore.app"
    bundle.mkdir()
    out = tmp_path / "out.ipa"
    for platform, error in (("iPhoneSimulator", "device build"), ("iPhoneOS", "Missing")):
        info = {"CFBundleSupportedPlatforms": [platform], "CFBundleExecutable": "Icestore"}
        (bundle / "Info.plist").write_bytes(plistlib.dumps(info))
        with pytest.raises(ValueError, match=error):
            package(bundle, out)
        assert not out.exists()
    files = ("Icestore", "Frameworks/Python.framework/Python", "app/cacert.pem",
             "app/icestore/web/page/index.html", "python/lib/python3.14/os.py",
             "app/icestore/host/native.py", "app/icestore/web/page/app.js")
    for name in files:
        path = bundle / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"fixture")
    package(bundle, out)
    with ZipFile(out) as archive:
        assert set(archive.namelist()) == {"Payload/Icestore.app/" + f for f in (*files, "Info.plist")}
        assert archive.testzip() is None
