# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
import sealgate


def test_version_is_set() -> None:
    assert sealgate.__version__ and sealgate.__version__ != "0.0.0"
