# Exponential Adversaries

- Operate on both bitstrings and (multi-)predicates on bitstrings
- Classical, but exponential speedup
- Can brute-force classical algorithms, but not exponential algorithms (iuncluding brute-force)

## Lifting PRFs or PRPs to xPRPs

Simply define it as a composition of the lifted PRF/PRP and the input. An input PRF must be secret though, lest an exponential attacker reverse it and recompose. This preserves bit-selector functions (as there is only a composition at the front), but there are negligible amounts of them.

If the input is insecure, the exponential attacker can find and exploit it in parallel.

### Security

Suppose the output is insecure. Apply it to bit-selector functions for all bits, then glue the outputs to get the input. This reduces to the input, which is also a PRF/PRP.

This also means that PRFs cannot be created lifted using this, as an exponential attacker can reverse the original function and then create the new function's inverse.

## xPRPs to xPRF families

Fix half of the bits of the output. An exponential adversary has to both brute-force the output's missing bits (easy) AND brute-force the input per missing bit (hard)