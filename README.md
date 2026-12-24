# Quota-Certified Encrypted Line-Ups for Cross-Bank Scam Warnings Before Instant Payment Release

> **Note:** This README is an ultra-condensed summary of the research reports published by Unpatentable.org. To view the full innovation documentation and explore the complete research, use the links at the bottom of this document.

**Domain:** [Digital & Information Technologies](https://unpatentable.org/innovation/?domain=digital-information-technologies)
**Subdomain:** [Homomorphic Encryption](https://unpatentable.org/innovation/?domain=digital-information-technologies&subdomain=homomorphic-encryption)

---

### Why We Invented This Technology
People tricked into sending bank transfers suffer most, especially older people and low-income families in countries moving to instant payments. UK reported losses alone run to roughly £450 million a year, and survey-based global estimates for all scams reach hundreds of billions of dollars (both figures are from memory, not confirmed by my search, and the global one is uncertain). A single loss can wipe out a household's savings and leave lasting shame and debt. [Settlement is fast and usually final](https://www.mastercard.com/us/en/news-and-trends/Insights/2026/app-fraud-real-time-payments.html), [the victim's bank lacks the full picture](https://www.flagright.com/post/instant-payment-and-app-scams-warrant-lower-sar-thresholds-in-the-eu), and [data-protection doubts deter some banks from sharing](https://www.trustsphere.ai/post/real-time-scam-disruption-the-operational-playbook-for-banks-after-app-reimbursement). The issue is known and early products exist, including [one vendor's consortium using partially homomorphic encryption](https://www.acoru.com/en/blog/ai-fraud-detection-banking), but I found no published evidence of an open, affordable method that small banks and mobile-money providers can run within a payment's few seconds. My estimate is that the best window is the next 2-5 years, before instant-payment systems settle on closed fraud networks or centralised databases of everyone's payments.

### The Innovation
## Abstract
Banks could pool encrypted suspicion about receiving accounts, but existing designs return a score and leave false alarms to policy. This disclosure places every account in an encrypted "line-up" of 16,384 similar accounts held in one ciphertext. Offline, servers homomorphically mark only accounts that several institutions suspect and that stand out from their line-up. Key-holders open one number, the count of marked accounts, and refuse to serve any table whose count exceeds a public quota. The false-alarm ceiling thus becomes a cryptographic precondition for decryption. The same line-up hides which account a payer's bank queried. Online work falls to about one ciphertext multiplication plus a validity test, giving an estimated response under one second on ordinary servers.

## Background & Prior Work
Multi-party anti-money-laundering scoring with jointly held keys is published ([ePrint 2024/065](https://eprint.iacr.org/2024/065.pdf)). Encrypted IBAN risk lookup across countries is described in a [Future of Privacy Forum brief](https://fpf.org/wp-content/uploads/2025/07/PETs-Use-Case_-Preventing-Financial-Fraud-Across-Different-Jurisdictions-with-Fully-Homomorphic-Encryption.pdf). Consortium triggers over pooled ciphertexts appear in [WO2023034848A1](https://patents.google.com/patent/WO2023034848A1/en), and recipient mule scores with optional encrypted computation in [WO2026105115A1](https://eureka.patsnap.com/patent/WO2026105115A1). [HULK](https://arxiv.org/pdf/2610.18391) tests top-10 membership under BFV-style encryption by counting lost comparisons.

These works cover encrypted aggregation, lookup and ranking. In the excerpts reviewed, none makes decryption conditional on a proven limit on how many accounts are flagged. None uses one ciphertext as both comparison group and query-hiding set. Those two linked features are the contribution here.

## Competitive Landscape & Strategic Edge
Payment networks and fraud vendors sell centralized payee scoring, which requires trusting an operator with visibility. Encrypted-computation vendors, including [H33-FraudShield](https://h33.ai/fraudshield/), advertise cross-bank queries on BFV ciphertexts. Confirmation-of-payee services check names, not suspicion. The shared blind spot is treating accuracy as a model property that is tuned and audited afterwards. Smaller institutions and regulators must then trust a threshold they cannot inspect. Here the maximum number of flagged accounts is public, checked at every refresh and enforced by independent key-holders. Moving all deep encrypted arithmetic offline also avoids the latency that makes encrypted model inference unattractive inside an instant-payment window.

## Core Concept
**Roles and addressing.** Participants are contributing institutions, two independently operated evaluators, and five key-holding nodes. Keys use replicated secret sharing: any three nodes can decrypt, any two learn nothing. When an account opens, its holding institution assigns it a random slot *j* in a cohort *c* of similar accounts (for example, "personal, under 90 days old"). Cohort identifiers are random, so evaluators cannot read the category. The existing payee-name or alias lookup returns a signed address token (*c*, *j*). Slots are permanent within a quarterly shuffle, after which institutions resubmit evidence, so moving slots cannot erase suspicion.

**Encrypted evidence.** Parameters are BFV with ring degree N = 16,384, plaintext modulus p = 65,537, and a ciphertext modulus of at most 438 bits including key-switching primes, the standard 128-bit security limit. One cohort fills the N slots of one ciphertext. Each institution converts local evidence about account *j* into a small integer x: 0–3 for large institutions and 0–1 for small ones. Examples include victim reports, rapid pass-through and device reuse. Twelve large and 27 small institutions give a maximum sum of 63. Evaluators add contributions to obtain encrypted S_j ∈ [0, 63].

**Offline marking, every 15 minutes.** For each cohort:
1. Compute encrypted powers S¹…S⁶³ (62 multiplications, depth 6).
2. For level ℓ, let P_ℓ be the public degree-63 polynomial over Z_p equal to 1 when S ≥ ℓ and 0 otherwise on [0, 63]. Every P_ℓ(S) is a cheap linear combination of the stored powers.
3. Find the cut ℓ*, the lowest level that is at least the floor τ = 7 and has count(ℓ) ≤ k. Counts fall as ℓ rises, so binary search over 57 levels needs six openings. If no level qualifies, nothing is marked.
4. Set F_j = P_ℓ*(S_j).

With τ = 7 and at most three points per institution, at least three institutions must independently suspect an account. Ties at the cut are excluded, so errors favour not warning.

**Counting without rotations.** For a batched plaintext polynomial m(X), the sum of all slots equals N·m₀ mod p, where m₀ is the constant coefficient. This holds because every other power of X sums to zero over the primitive 2N-th roots of unity. Evaluators therefore extract only the constant coefficient as an LWE ciphertext. Nodes jointly decrypt that single number, adding at least 40 bits of flooding noise. No individual slot is opened.

**The quota certificate.** Before signing a table, nodes jointly choose random slot weights ρ after F is fixed, then open:
- **Binary test:** Σρ_j·F_j(F_j − 1) = 0 mod p, run twice (soundness error about 2⁻³²).
- **Count test:** ΣF_j ≤ k.

Since N < p, passing both means that at most k accounts are marked, with no wraparound. An out-of-range contribution makes P_ℓ(S_j) an arbitrary field element, which the binary test catches. Nodes sign the table's hash only if both tests pass and the two evaluators' deterministic outputs match. Honest nodes refuse decryption shares for unsigned tables.

Two quotas run in parallel: k₁ = 4 (strong) and k₂ = 32 (advisory), or 0.024% and 0.2% of a full cohort. The served table is G = F⁽¹⁾ + F⁽²⁾, with values 0, 1 or 2. Under-filled cohorts receive proportionally smaller quotas.

**Online query.**
1. The payer's bank receives (*c*, *j*), encrypts a one-hot selector u with u_j = 1, and sends it with *c* and an anonymous, rate-limited token tied to a live payment order.
2. Evaluators compute G_c ⊙ u and extract its constant coefficient, which encodes G_c[j].
3. Nodes verify Σρ_i·u_i(u_i − 1) = 0 (twice) and Σu_i = 1. These use the same one-coefficient opening and prevent a bank from extracting several accounts at once.
4. Nodes send noise-flooded decryption shares privately to the bank, which combines them and multiplies by N. Only the bank learns 0, 1 or 2.

Evaluators learn that some bank asked about one of up to 16,384 accounts, but not which one. Level 1 triggers a specific warning. Level 2 triggers a short payer-side pause with a human callback. Neither level freezes the receiving account. If no answer arrives within 1.5 seconds, the bank applies its normal rules.

**Technology-assessment ratchet.** Quotas are public "harm budgets" set per account category by a panel including consumer representatives. Let A be the fraction of flags later overturned on appeal and A* the published target. If A > A*, the next quota becomes ⌊k·A*/A⌋ automatically. Increases require a recorded panel decision. Assessment findings therefore change what the nodes will decrypt.

## Physics & Logical Feasibility
All figures are design estimates. Starting from about 345 bits of noise budget, evidence addition uses 5, depth-6 powers about 204, and the linear combination about 22, leaving roughly 114. The online multiplication uses about 34 more, leaving room for 40-bit flooding. The binary test is tightest, with about 9 bits of margin, so N = 32,768 is the fallback.

At 60 ms per multiplication, a cohort needs about 5 core-seconds. Sixty-four million accounts form about 4,096 cohorts, or 5.7 core-hours per refresh, which is about 23 cores continuously per evaluator. Online, a 1.55 MB selector takes about 125 ms at 100 Mbit/s, computation about 150 ms and node rounds about 100 ms, totalling roughly 0.4 seconds. Security assumes at most two corrupt nodes and evaluators that do not collude to falsify results.

## Implementation Readiness & Key Constraints
Batched BFV libraries, threshold decryption and payee-lookup services already exist. Integration and the quota certificate are the new work.

- **Months 0–6:** open-source prototype, exact noise analysis and synthetic-data benchmarks.
- **Months 6–12:** external cryptographic review, evidence calibration and legal assessment.
- **Months 12–24:** shadow operation with three to five institutions, with no customer-facing warnings.
- **Months 24–36:** limited live warnings for first-time payees, then wider rollout.

The main constraints are upload volume and evidence freshness. A full contribution is about 6.3 GB, or 56 Mbit/s over 15 minutes. Smaller institutions can instead send a fixed 64 cohort updates per cycle, padded with dummies, so traffic does not reveal activity. More than 39 contributors requires a larger score range and probably N = 32,768.

## Utility & Purpose
The system addresses authorized payment scams, where the victim approves the transfer and recovery is unlikely once funds move on. It gives the payer's institution the one fact it lacks: several others already distrust this destination. Banks, credit unions and mobile-money providers receive the same answer regardless of size. Payers get a warning based on corroborated evidence instead of a generic message they have learned to ignore. Legitimate recipients gain protection too, because no single institution can trigger a flag and the number flagged is capped. The best first use is payments to new payees, where risk is concentrated and a short pause is most acceptable.

## Potential Applications & Impact
Beyond scams, quota-certified decryption suits any setting where organizations jointly flag people or things and over-flagging causes harm. Examples include duplicate-benefit checks, insurance claims review, counterfeit-medicine lots and compromised-device lists. Each could publish a flag limit that key-holders enforce.

For homomorphic encryption, the work suggests a reusable enabling primitive: opening a tiny certified aggregate to authorize later use of a much larger encrypted table. It also illustrates a practical division of labour, with deep circuits running on a schedule and shallow ones answering live requests. For technology assessment, it turns a social limit into a parameter that software must satisfy, which could let regulators examine a system's maximum reach without seeing personal data. Wider use would need separate scrutiny, since a capped flag can still be an unfair one.

## Market/Adoption Feasibility (If Applicable)
Estimated development cost is $6–9 million: engineering and cryptography $3–4 million, institutional integration $1.5–2.5 million, security review and legal work $1–1.5 million, and pilot operation $0.5–1 million. Computation uses commodity servers. At about 0.15 core-seconds per query, a 64-core machine handles roughly 400 queries per second, and capacity scales by adding replicas. Reimbursement duties for scam losses, as in the United Kingdom, and payee-verification requirements in the European Union strengthen the commercial case. The largest barrier is coordination: at least three contributors must see an account before any flag is possible, so early coverage will be modest.

## Risk & Counterarguments
The quota bounds how many accounts are flagged at one time, not whether each flag is correct. Turnover means more accounts may be flagged over a year. Busy innocent accounts could affect many payments. Criminals might fill cohorts with suspicious decoys, although random placement makes targeting difficult and unusual cut levels reveal saturation. New mule accounts may move money before evidence refreshes. Malicious contributors can fail certification and deny service, so contributions need spot audits. Key-holders see cohort-level counts, and repeated queries reveal cohort-level timing. Data-protection law may still treat encrypted evidence as personal data, requiring a lawful basis, notice and a workable appeal route.

## Open Questions & Future Research Directions
Priorities include a formal security proof for the combined tests, tighter noise bounds, and protection against evaluators colluding with contributors. Opening only the cut level, instead of intermediate counts, would reduce leakage through a small secure comparison. Faster single-cohort updates could shorten the evidence delay from minutes to seconds. Field research should test how quotas compare with fraud prevalence in each account category, and whether corroborated warnings change victims' decisions. Double-counting also needs study, because several institutions may report the same underlying incident. Finally, cross-border use will require separate quotas, key-holders and appeal processes that remain compatible.

## Novelty Threshold Justification
**Medium Novelty.** Encrypted aggregation, threshold decryption, private lookup and indicator polynomials are known. The closest works found are [ePrint 2024/065](https://eprint.iacr.org/2024/065.pdf) for joint-key account scoring, [WO2023034848A1](https://patents.google.com/patent/WO2023034848A1/en) for consortium triggers, and [HULK](https://arxiv.org/pdf/2610.18391) for count-based top-k tests. New relative to them is the combination of: (1) a binary-and-count certificate that key-holders require before serving any decryption from a flag table; (2) one ciphertext acting as both comparison group and query-hiding set; and (3) one-coefficient openings that validate both tables and queries. This assessment rests on recall and three searches of excerpts, not a full patentability search.

## References & Prior Art Checks
- [ePrint 2024/065](https://eprint.iacr.org/2024/065.pdf), privacy-preserving anti-money laundering
- [WO2023034848A1](https://patents.google.com/patent/WO2023034848A1/en), homomorphic triggering
- [WO2026105115A1](https://eureka.patsnap.com/patent/WO2026105115A1), recipient mule scoring
- [HULK, arXiv 2610.18391](https://arxiv.org/pdf/2610.18391)
- [FPF issue brief](https://fpf.org/wp-content/uploads/2025/07/PETs-Use-Case_-Preventing-Financial-Fraud-Across-Different-Jurisdictions-with-Fully-Homomorphic-Encryption.pdf)
- [H33-FraudShield](https://h33.ai/fraudshield/), vendor claims
- Recalled: Brakerski/Fan–Vercauteren (BFV) scheme

**Prior art searched:**
1. "homomorphic encryption cross-bank mule account detection beneficiary account risk score before instant payment threshold decryption multiple banks". Used: ePrint 2024/065, WO2026105115A1, H33-FraudShield.
2. "homomorphic encryption top-k encrypted scores bounded number of flagged items threshold decryption only if count below limit false positive cap conformal rank". Used: HULK.
3. "patent encrypted fraud score payee account aggregated from multiple financial institutions homomorphic encryption private information retrieval query before payment release". Used: WO2023034848A1, FPF brief.

---

### About the Reports
Each innovation on Unpatentable.org is published as a three-part open documentation set:
- **Innovation Report** – the master blueprint describing the first principals concept, mechanism, and rationale behind the invention.
- **Implementation Guide** – a step-by-step, practical manual detailing how to build or prototype the innovation. Includes estimated cost breakdown.
- **Industry Impact Report** – an analytical overview exploring the potential economic, industrial, and societal effects of the innovation.

Together, these documents form a complete public disclosure package — enabling researchers, developers, and policymakers to understand, replicate, and build upon each invention.

---

### Explore this Innovation
- [Innovation Report](https://unpatentable.org/innovation/quota-certified-encrypted-line-ups-for-cross-bank-scam-warnings-before-instant-payment-release)
- [Implementation Guide](https://unpatentable.org/innovation/implementation-guide-quota-certified-encrypted-line-ups-for-cross-bank-scam-warnings-before-instant-payment-release)
- [Industry Impact Report](https://unpatentable.org/innovation/industry-impact-report-quota-certified-encrypted-line-ups-for-cross-bank-scam-warnings-before-instant-payment-release)

### Download PDFs
- [Innovation Report (PDF)](https://unpatentable.org/wp-content/uploads/2026/12/Quota-Certified-Encrypted-Line-Ups-for-Cross-Bank-Scam-Warnings-Before-Instant-Payment-Release.pdf)
- [Implementation Guide (PDF)](https://unpatentable.org/wp-content/uploads/2026/12/Implementation-Guide-Quota-Certified-Encrypted-Line-Ups-for-Cross-Bank-Scam-Warnings-Before.pdf)
- [Industry Impact Report (PDF)](https://unpatentable.org/wp-content/uploads/2026/12/Industry-Impact-Report-Quota-Certified-Encrypted-Line-Ups-for-Cross-Bank-Scam-Warnings-Befo.pdf)

---

**Timestamps:**
- [View Main Innovation Report on Arweave](https://arweave.net/_stCo4FqZsqEYfI35IHiINppWWYXERWdnD4x6gAqt4Q)
- [View Implementation Guide on Arweave](https://arweave.net/fAiHUDJyyV2lgHxGzti0_oSTBzaJqw6NHifEuN5uXnw)

**Suggested Citation:**
> Unpatentable.org (2026). *Quota-Certified Encrypted Line-Ups for Cross-Bank Scam Warnings Before Instant Payment Release.* Defensive Publication Series.
> https://unpatentable.org/innovation/quota-certified-encrypted-line-ups-for-cross-bank-scam-warnings-before-instant-payment-release

---

```json
{
  "domain": "Digital & Information Technologies",
  "subdomain": "Homomorphic Encryption",
  "published": "2026-12-24",
  "arweave_main_tx": "_stCo4FqZsqEYfI35IHiINppWWYXERWdnD4x6gAqt4Q",
  "license": "CC BY 4.0",
  "arweave_implementation_tx": "fAiHUDJyyV2lgHxGzti0_oSTBzaJqw6NHifEuN5uXnw",
  "value_unlocked": "$1B"
}
```

Unpatentable.org is a public library of timestamped defensive publications —
open innovations released into the commons to prevent monopolization, democratize knowledge, and accelerate human progress.

License: CC BY 4.0
