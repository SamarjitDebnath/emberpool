"""Adversarial test suite: hostile guest code against the real backends.

One file per attack class. Every test is marked `vm`, runs its pool in a
private namespace that plays the host (so nothing depends on or touches the
real host firewall), and checks what the host observes, never what the guest
reports (docs/40-rules.md rules 1, 2 and 17).
"""
