"""DiffAuth: differential authorization tester.

Record two authenticated users' traffic (as HAR files, the format every browser DevTools
exports), then replay EACH request under BOTH sessions and compare the responses. A request
that succeeds for its owner but ALSO succeeds for the other user is a broken access control
(IDOR / BOLA) candidate.

Use only on applications you own or are explicitly authorised to test.
"""
__version__ = "0.1.0"
