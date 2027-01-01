# The scanner library binds time.sleep as a default argument when it is imported. Its first import inside a test that replaced time.sleep kept that
# replacement for every later test of the same process, so it is loaded here, before any test runs (tests.test_hermetic_runner).
from cvengine_scanner.probes import version_probes  # noqa: F401
