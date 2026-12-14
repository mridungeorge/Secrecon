# Acceptable use

SecRecon is a defensive tool. By using it you agree to the following.

1. **Only your own assets, or assets you have written permission to assess.**
   Every run needs a scope manifest with an owner attestation. Do not attest to
   ownership or authorisation you do not have.
2. **No third parties.** Do not point it at a system, domain, repository, cloud
   tenant or AI application that belongs to someone else without their written
   permission. The DNS ownership check exists to enforce this; do not work
   around it.
3. **No people-targeting.** Discovery is scoped to domains and organisations,
   never to individuals. Do not use it to profile a person.
4. **No exploitation.** The tool does not produce weaponised exploits and must
   not be modified to do so under this name. Validation probes are benign
   canaries, run only against lab targets or verified-owned assets with
   approval.
5. **Keep the guardrails.** The scope gate, action tiers, approval step, audit
   log and redaction are the product. Removing them is not a supported use.
6. **Follow the law and your contracts.** Unauthorised security testing is an
   offence in most jurisdictions. You are responsible for how you use the tool.

Findings are leads, not verdicts. Confirm them against the evidence before
acting, especially on real assets, where accuracy has not yet been measured.
