"""Signs an IPA with a self-made certificate, for check_macos.sh."""

import sys
from pathlib import Path

from icestore.sign import signer
from icestore.sign.ipa import Ipa
from tests.sign.build import make_identity, make_profile

options = signer.Options()
with Ipa(Path(sys.argv[1])) as ipa:
    provisions = {n.original: (n.original, make_profile(n.original)) for n in signer.needs(ipa, options)}
    signer.sign(ipa, options, make_identity(), provisions, {}, Path(sys.argv[2]))
