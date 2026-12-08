# Copyright 2026 Carlos Andrés Planchón Prestes
# Licensed under the Apache License, Version 2.0

import warnings

from cryptography.utils import CryptographyDeprecationWarning

# cryptography 51 deprecated DSA and warns wherever one of its DSA types is imported. pyHanko
# imports one as it loads, so the warning came out on stderr ahead of every command. firmauy signs
# with the cédula's RSA key and has no DSA path, so it asks nothing of a firmauy user. Only that
# message is ignored, and only when pyHanko's own modules raise it. The filter has to be in place
# before the imports below, which load pyHanko.
warnings.filterwarnings(
    "ignore",
    message="DSA is deprecated",
    category=CryptographyDeprecationWarning,
    module=r"pyhanko\.",
)

from firmauy import api  # noqa: E402
from firmauy.cli import app  # noqa: E402
from firmauy.constants import DEFAULT_PKCS11_LIB  # noqa: E402

__all__ = ["api", "app", "DEFAULT_PKCS11_LIB"]
