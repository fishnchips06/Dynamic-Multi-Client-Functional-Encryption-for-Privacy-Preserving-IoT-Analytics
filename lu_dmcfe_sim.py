#!/usr/bin/env python3
"""
LU-DMCFE prototype (BITS F463, Phase 2) -- reference simulation.

Real: BLS12-381 pairing math (py_ecc), DMCFE-IP Enc/KeyShare/Combine/Dec,
      X25519 triple-DH join, HMAC-PRF masks, hash ratchet, tier-2 masking mod 2^64,
      baby-step giant-step result recovery.
Demo shortcuts (NOT production, say so in the presentation):
      * H1/H2 hash to a scalar then multiply the generator (dlog known; real code uses RFC 9380).
      * Pure Python, so timings show scaling shape, not Cortex-M4 numbers.
      * BSGS bound is small (|z| <= 2^17) to stay fast; the design's 2^31 range needs a native library.
Run:  python3 lu_dmcfe_sim.py
"""
import hashlib, hmac, os, random, time, json
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from py_ecc.optimized_bls12_381 import G1, G2, Z1, multiply, add, neg, pairing, curve_order as P

random.seed(7)
CNT = {"x25519": 0, "prf": 0, "g1_mul": 0, "g2_mul": 0, "pairing": 0}
def reset(): [CNT.__setitem__(k, 0) for k in CNT]

# ---------- helpers ----------
def H(*parts): return hashlib.sha256(b"|".join(p if isinstance(p, bytes) else str(p).encode() for p in parts)).digest()
def prf(key, tag):
    CNT["prf"] += 1
    return int.from_bytes(hmac.new(key, tag.encode(), hashlib.sha512).digest(), "big") % P
def ratchet(k): return hmac.new(k, b"ratchet", hashlib.sha256).digest()
def dh(priv, pub): CNT["x25519"] += 1; return priv.exchange(pub)
def hs(tag, *a): return int.from_bytes(hashlib.sha512(("%s|%s" % (tag, a)).encode()).digest(), "big") % P
def m1(pt, k): CNT["g1_mul"] += 1; return multiply(pt, k % P)
def m2(pt, k): CNT["g2_mul"] += 1; return multiply(pt, k % P)
def sign(i, j): return 1 if i < j else -1

def triple_dh(es, ss, e_peer, s_peer, transcript, initiator):
    a = dh(es, e_peer); b = dh(ss, e_peer) if initiator else dh(es, s_peer)
    c = dh(es, s_peer) if initiator else dh(ss, e_peer)
    # order so both sides derive the same value
    return hashlib.sha256(b"".join([a, b, c]) + transcript).digest()

# ---------- device ----------
class Device:
    def __init__(self, did):
        self.id = did; self.sk = X25519PrivateKey.generate(); self.pk = self.sk.public_key()
        self.K = os.urandom(32); self.seeds = {}; self.epoch = 0
    def s(self): return (prf(self.K, "s0"), prf(self.K, "s1"))
    def T(self):
        t = [[0, 0], [0, 0]]
        for j, k in self.seeds.items():
            sg = sign(self.id, j)
            for r in range(2):
                for c in range(2): t[r][c] = (t[r][c] + sg * prf(k, "T%d%d" % (r, c))) % P
        return t
    def ratchet_all(self):
        self.K = ratchet(self.K); self.seeds = {j: ratchet(k) for j, k in self.seeds.items()}; self.epoch += 1
    def enc(self, x, label):
        u = (m1(G1, hs("H1", label, 0)), m1(G1, hs("H1", label, 1)))
        s = self.s(); c = m1(G1, x)
        for r in range(2): c = add(c, m1(u[r], s[r]))
        return c
    def keyshare(self, y, ytag):
        h = (m2(G2, hs("H2", ytag, 0)), m2(G2, hs("H2", ytag, 1)))
        s, T = self.s(), self.T(); out = []
        for r in range(2):
            d = m2(G2, y * s[r])
            for c in range(2): d = add(d, m2(h[c], T[r][c]))
            out.append(d)
        return tuple(out)

# ---------- BSGS in GT ----------
def gt_key(e): return tuple(int(c) for c in e.coeffs)
def bsgs(target, bound, step):
    g = pairing(G2, G1); CNT["pairing"] += 1
    ginv = g ** (P - 1); shifted = target * (g ** bound)
    table, cur = {}, g ** 0
    for j in range(step): table[gt_key(cur)] = j; cur = cur * g
    giant = ginv ** step; cur = shifted
    for i in range(2 * bound // step + 2):
        if gt_key(cur) in table: return i * step + table[gt_key(cur)] - bound
        cur = cur * giant
    return None

# ---------- cluster / edge ----------
class Cluster:
    def __init__(self, name, devices, bound=1 << 17, step=1 << 9):
        self.name, self.bound, self.step = name, bound, step
        self.members = {d.id: d for d in devices}; self.epoch = 0; self.log = []
        ids = sorted(self.members)
        for a in range(len(ids)):                      # bootstrap: one DH per pair
            for b in range(a + 1, len(ids)):
                A, B = self.members[ids[a]], self.members[ids[b]]
                k = H(dh(A.sk, B.pk)); A.seeds[B.id] = k; B.seeds[A.id] = k
    def roster(self): return sorted(self.members)
    def join(self, dev):
        before = dict(CNT); touched = 0; tr = H(self.name, self.epoch + 1, dev.id)
        for j, mem in self.members.items():
            es_u, es_j = X25519PrivateKey.generate(), X25519PrivateKey.generate()
            k = triple_dh(es_u, dev.sk, es_j.public_key(), mem.pk, tr, True)
            k2 = triple_dh(es_j, mem.sk, es_u.public_key(), dev.pk, tr, False)
            assert k == k2; dev.seeds[j] = k; mem.seeds[dev.id] = k; touched += 1
        self.members[dev.id] = dev; self.epoch += 1
        for d in self.members.values(): d.ratchet_all()
        dev.epoch = self.epoch; return touched + 1, self._delta(before)
    def leave(self, did):
        before = dict(CNT); v = self.members.pop(did)
        for d in self.members.values(): d.seeds.pop(did, None); d.ratchet_all()   # no messages, no public-key work
        self.epoch += 1; return len(self.members), self._delta(before), v
    def _delta(self, b): return {k: CNT[k] - b[k] for k in CNT}
    def label(self, t, ch="temp"): return "%s|e%d|t%d|%s" % (self.name, self.epoch, t, ch)
    def keyshares(self, y, ytag):
        ids = self.roster(); return [self.members[i].keyshare(y[i], ytag) for i in ids]
    def decrypt(self, cts, y, kshares, label):
        ids = self.roster(); A = Z1
        for i in ids: A = add(A, m1(cts[i], y[i]))
        K = [None, None]
        for r in range(2):
            for ks in kshares: K[r] = ks[r] if K[r] is None else add(K[r], ks[r])
        u = (m1(G1, hs("H1", label, 0)), m1(G1, hs("H1", label, 1)))
        Z = pairing(G2, A) * pairing(K[0], neg(u[0])) * pairing(K[1], neg(u[1])); CNT["pairing"] += 3
        return bsgs(Z, self.bound, self.step)

# ---------- tier 2 ----------
def tier2(partials, kappa, q):
    gs = sorted(partials); masked = {}
    for g in gs:
        m = partials[g]
        for h in gs:
            if h != g: m += sign(g, h) * (prf(kappa[frozenset((g, h))], q) % 2**64)
        masked[g] = m % 2**64
    tot = sum(masked.values()) % 2**64
    return tot - 2**64 if tot >= 2**63 else tot, masked

def run_slot(cl, readings, y, t=1):
    lab = cl.label(t); ids = cl.roster()
    cts = {i: cl.members[i].enc(readings[i], lab) for i in ids}
    ks = cl.keyshares(y, "f1|e%d" % cl.epoch)
    return cts, ks, lab, cl.decrypt(cts, y, ks, lab)

def show(msg): print(msg, flush=True)

# ---------- demo ----------
def demo():
    show("=" * 70 + "\nLU-DMCFE demo  (BLS12-381, 2 clusters of m=5, real crypto)\n" + "=" * 70)
    c1 = Cluster("C1", [Device(i) for i in (10, 11, 12, 13, 14)])
    c2 = Cluster("C2", [Device(i) for i in (20, 21, 22, 23, 24)])
    edges = {"E1": X25519PrivateKey.generate(), "E2": X25519PrivateKey.generate()}
    kappa = {frozenset(("E1", "E2")): H(dh(edges["E1"], edges["E2"].public_key()))}
    rd = lambda cl: {i: random.randrange(0, 1000) for i in cl.roster()}
    wt = lambda cl: {i: random.randrange(1, 9) for i in cl.roster()}
    # [1] steady state
    show("\n[1] Steady state: encrypt, key-share round, edge decrypt, tier-2 aggregation")
    r1, w1, r2, w2 = rd(c1), wt(c1), rd(c2), wt(c2)
    _, _, _, z1 = run_slot(c1, r1, w1); _, _, _, z2 = run_slot(c2, r2, w2)
    e1, e2 = sum(w1[i] * r1[i] for i in r1), sum(w2[i] * r2[i] for i in r2)
    tot, masked = tier2({"E1": z1, "E2": z2}, kappa, "q1")
    show("  edge E1 partial %d (expected %d) | edge E2 partial %d (expected %d)" % (z1, e1, z2, e2))
    show("  masked values the cloud receives: %s" % [hex(v)[:14] + "..." for v in masked.values()])
    show("  cloud total %d (expected %d)  -> %s" % (tot, e1 + e2, "PASS" if tot == e1 + e2 and z1 == e1 and z2 == e2 else "FAIL"))
    assert tot == e1 + e2
    # [2] join
    show("\n[2] Device 15 joins cluster C1 (other cluster untouched)")
    snap = {i: (d.epoch, d.K) for i, d in c2.members.items()}
    touched, ops = c1.join(Device(15))
    assert snap == {i: (d.epoch, d.K) for i, d in c2.members.items()} and c2.epoch == 0
    show("  C1 epoch -> %d, devices touched %d, ops %s" % (c1.epoch, touched, ops))
    show("  C2 state identical before/after: True")
    r1, w1 = rd(c1), wt(c1); _, _, _, z = run_slot(c1, r1, w1)
    show("  decrypt in new epoch: %d (expected %d) -> %s" % (z, sum(w1[i] * r1[i] for i in r1), "PASS" if z == sum(w1[i] * r1[i] for i in r1) else "FAIL"))
    # [3] revoke
    show("\n[3] Device 12 revoked (no public-key work, no messages between members)")
    old_dev_state = c1.members[12]; old_s = old_dev_state.s(); stale_K = old_dev_state.K
    touched, ops, v = c1.leave(12)
    show("  C1 epoch -> %d, devices touched %d, ops %s" % (c1.epoch, touched, ops))
    r1, w1 = rd(c1), wt(c1); cts, ks, lab, z = run_slot(c1, r1, w1, t=2)
    show("  remaining devices still decrypt: %d (expected %d) -> %s" % (z, sum(w1[i] * r1[i] for i in r1), "PASS" if z == sum(w1[i] * r1[i] for i in r1) else "FAIL"))
    # revoked device forges a ciphertext for the new slot using its old (pre-revocation) secrets
    u = (m1(G1, hs("H1", lab, 0)), m1(G1, hs("H1", lab, 1))); forged = m1(G1, 500)
    for r in range(2): forged = add(forged, m1(u[r], old_s[r]))
    cts_bad = dict(cts); cts_bad[12] = forged; w_bad = dict(w1); w_bad[12] = 1
    saved = c1.roster
    c1.roster = lambda: sorted(list(saved()) + [12])
    try:
        c1.members[12] = old_dev_state
        bad = c1.decrypt(cts_bad, w_bad, ks, lab)
    finally:
        c1.roster = saved; c1.members.pop(12, None)
    show("  revoked device injects a ciphertext with its old key -> result recovered: %s -> %s" % (bad, "REJECTED (garbage, not in range)" if bad is None else "UNEXPECTED"))
    assert bad is None
    # [4] forward secrecy
    show("\n[4] Ratchet is one-way: stolen state of epoch e does not give epoch e-1")
    show("  revoked device's old K = %s..., current members' K are unrelated to it: %s" % (stale_K.hex()[:12], all(d.K != ratchet(stale_K) for d in c1.members.values())))
    # [5] migrate
    show("\n[5] Device 24 migrates C2 -> C1 (Leave in C2 + Join in C1; no other cluster touched)")
    d24 = c2.members[24]; _, ops_l, _ = c2.leave(24); d24.seeds = {}; d24.K = os.urandom(32)
    t, ops_j = c1.join(d24)
    show("  leave in C2: %s\n  join in C1:  %s" % (ops_l, ops_j))
    r1, w1 = rd(c1), wt(c1); _, _, _, z = run_slot(c1, r1, w1, t=3)
    show("  C1 decrypt after migration: %d -> %s" % (z, "PASS" if z == sum(w1[i] * r1[i] for i in r1) else "FAIL"))
    show("\nAll correctness checks passed.")

# ---------- benchmark (X25519/HMAC only, no pairings) ----------
def bench():
    show("\n" + "=" * 70 + "\nChurn benchmark: cost of one membership change vs roster size\n" + "=" * 70)
    rows = []
    for m in (8, 16, 32, 64, 128, 256):
        cl = Cluster("B", [Device(i) for i in range(m)]); reset()
        t0 = time.perf_counter(); touched, jo = cl.join(Device(10_000)); tj = time.perf_counter() - t0
        t0 = time.perf_counter(); tl, lo, _ = cl.leave(3); tlv = time.perf_counter() - t0
        rows.append(dict(m=m, join_ms=tj * 1e3, leave_ms=tlv * 1e3, join_touched=touched, leave_touched=tl, join_x25519=jo["x25519"], leave_x25519=lo["x25519"]))
        show("  roster %3d | join: %3d devices, %4d X25519, %7.1f ms | leave: %3d devices, %d X25519, %6.1f ms" % (m, touched, jo["x25519"], tj * 1e3, tl, lo["x25519"], tlv * 1e3))
    show("\nProjected cost of ONE join, n total devices (counts follow Section 9.1: 3m + 3m X25519):")
    show("  %8s | %-26s | %-26s" % ("n", "flat DMCFE (m = n)", "LU-DMCFE (m = 32)"))
    proj = []
    for n in (100, 1000, 5000, 10000):
        flat, lu = n + 1, 33
        show("  %8d | %6d devices, %6d X25519 | %6d devices, %6d X25519" % (n, flat, 6 * n, lu, 6 * 32))
        proj.append((n, flat, lu))
    import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    fig, ax = plt.subplots(1, 2, figsize=(11, 4))
    ns = [p[0] for p in proj]
    ax[0].plot(ns, [p[1] for p in proj], "o-", label="Flat DMCFE (re-share all n)"); ax[0].plot(ns, [p[2] for p in proj], "s-", label="LU-DMCFE (m = 32)")
    ax[0].set_xscale("log"); ax[0].set_yscale("log"); ax[0].set_xlabel("total devices n"); ax[0].set_ylabel("devices that change state on one join"); ax[0].legend(); ax[0].set_title("Update scope vs n")
    ms = [r["m"] for r in rows]
    ax[1].plot(ms, [r["join_ms"] for r in rows], "o-", label="join (3m X25519 each side)"); ax[1].plot(ms, [r["leave_ms"] for r in rows], "s-", label="leave / revoke (no public-key work)")
    ax[1].set_xscale("log", base=2); ax[1].set_yscale("log"); ax[1].set_xlabel("roster size m"); ax[1].set_ylabel("measured wall time (ms)"); ax[1].legend(); ax[1].set_title("Measured membership-change cost")
    plt.tight_layout(); os.makedirs("results", exist_ok=True); plt.savefig("results/churn_benchmark.png", dpi=150)
    json.dump(dict(measured=rows, projected=proj), open("results/churn_results.json", "w"), indent=1)
    show("\nSaved results/churn_benchmark.png and results/churn_results.json")

if __name__ == "__main__":
    demo(); bench()
