# LU-DMCFE: Authenticated Ciphertext Admission and Security Regression Testing

## Motivation
The original prototype demonstrates revocation by manually reintroducing a removed device into the roster and observing failure to recover a bounded discrete logarithm. This is not an explicit authentication or admission mechanism. We therefore evaluate a separate, experimental ingress layer that checks messages before they enter aggregation.

## Method
Each device has an Ed25519 signing key, with its public key registered in a trusted local roster. Each signature binds a domain separator, cluster identifier, epoch, slot, device identifier, channel and serialized ciphertext. The gateway checks cluster, epoch, slot, channel, roster membership, payload length and signature, then rejects a duplicate submission for the same device and context. Roster changes advance the epoch by exactly one. The original functional-encryption mathematics is unchanged.

## Experimental results
The standalone Python unittest suite was executed successfully: 14/14 tests passed. These cover valid input, unknown and revoked devices, stale and future epochs, replay, payload tampering, impersonation, cross-cluster submission, wrong slot, invalid length, roster rollback, continued operation for a remaining member, and ensuring an invalid signature does not consume the submission opportunity. Tests use synthetic 48-byte payloads; they validate the admission layer rather than the underlying functional encryption.

## Integration
The supplied integration demo serializes actual BLS12-381 G1 ciphertexts, signs and validates them, and invokes the existing Cluster.decrypt method before and after revocation. This demo is supplied but was not executed in the development environment because py_ecc was unavailable. Run it locally and record actual output before claiming end-to-end validation.

## Limitations
The roster is assumed to originate from a trusted local control plane; remote roster signatures, key enrollment and persistence are not implemented. Replay state is in memory only; a production system needs durable state, bounded retention and concurrency control. Payload length is not a full curve/subgroup validity check. Signatures do not ensure truthful sensor readings or authorize functions. The original insecure hash-to-group shortcut remains unchanged. This is not a formal security proof, production implementation, or evidence of complete FE security. Signature size is 64 bytes, adding 64 bytes plus metadata to each 48-byte ciphertext. Runtime overhead has not been benchmarked.

## Reproduction
Copy the Python files into the repository root alongside lu_dmcfe_sim.py. Install the repository requirements. Run:

    python -m unittest -v test_ingress
    python integration_demo.py

The first command is the verified standalone test suite. The second command requires py_ecc and should be independently verified before submission. The supplied test_results.txt records actual standalone test output.

## Attribution
This extension was prepared with AI assistance. Review, run and understand the code yourself, disclose assistance according to course policy, and distinguish this extension from the team's original implementation.
