# Nullplane Contributor License Agreement (CLA)

Thank you for your interest in contributing to Nullplane.

To preserve a clean, auditable intellectual-property chain of title for both Apache-2.0 open-source users and commercial/enterprise licensing, every contributor submits contributions under the following terms (modeled on the Apache Individual Contributor License Agreement v2.0 and harmonized with Austrian and German copyright law):

1. **Definitions & Beneficiary.**
   - **"Beneficiary"** means **Marsel Nenaj, Vienna, Austria, as Nullplane project maintainer, and any successor legal entity holding the Nullplane project IP**.
   - **"You"** means the individual copyright owner or the legal entity authorized by the copyright owner making this Agreement.
   - **"Work"** means the Nullplane software project and any derivative, collective, open-source (Apache-2.0), or commercial software distribution managed or distributed by the Beneficiary that incorporates or combines with Your Contribution(s).
   - **"Contribution"** means any original work of authorship, including source code, documentation, policies, or test vectors, intentionally submitted via pull request, patch, or issue for inclusion in the Work.

2. **Grant of Non-Exclusive Copyright License & Austrian/German `UrhG` Commercial Exploitation Rights.**
   Subject to the terms of this Agreement, You hereby grant to the Beneficiary (**Marsel Nenaj, Vienna, Austria, as Nullplane project maintainer, and any successor legal entity holding the Nullplane project IP**) a perpetual, worldwide, **non-exclusive**, no-charge, royalty-free, irrevocable copyright license - and, to the fullest extent permitted under the **Austrian Copyright Act (*Urheberrechtsgesetz - UrhG*, §§ 14-18a, 24 Abs 1 Satz 1, 24 Abs 2, 40b, 40c)** and comparable provisions of the **German Copyright Act (*UrhG*, §§ 31, 69b)**, a perpetual, worldwide, **non-exclusive**, transferable, and sublicensable **commercial exploitation permit (*Werknutzungsbewilligung* / *einfaches Nutzungsrecht*)** - to reproduce, adapt, translate, prepare derivative works of, publicly display, publicly perform, distribute, relicense, sublicense, and commercially exploit Your Contributions and such derivative works as part of the Work under both **Apache-2.0** and **commercial licenses**. Because this grant is strictly non-exclusive, You retain ownership of Your Contributions and remain free to use, license, or publish them elsewhere.

   To the fullest extent permitted by applicable law, this grant covers all currently known modes of exploitation as well as future or currently unknown modes of exploitation (*unbekannte Nutzungsarten*), provided that where statutory formal requirements (such as written form / *Schriftform* under **§ 24c Abs 2 Austrian *UrhG*** or **§ 31a German *UrhG***) apply to unknown modes of exploitation, You agree upon reasonable request to execute a supplemental written instrument confirming such grant.

   You hereby grant explicit, unconditional, and irrevocable consent under **Austrian *UrhG* § 27 Abs 2 (including by analogy for a *Werknutzungsbewilligung*)** (in addition to statutory free transferability for computer programs under **Austrian *UrhG* § 40c**) permitting the Beneficiary to transfer or assign the granted exploitation permit (*Werknutzungsbewilligung*) and licenses in whole or in part to any third party without requiring separate or further contributor consent, including without limitation in connection with corporate restructuring, incorporation, transfer of business, asset deals, share deals, mergers, or a change of control to a successor legal entity (such as an Austrian FlexCo/GmbH or acquirer).

   For computer programs, statutory revocation for non-use does not apply under **§ 40c Austrian *UrhG***; for non-software Contributions (such as documentation or policies), You waive statutory non-use revocation rights under **§ 29 Austrian *UrhG*** (and comparable provisions including § 41 German *UrhG*) to the maximum extent permitted by law (including the maximum advance waiver period under § 29 Abs 3 *UrhG*). Strictly to the extent permitted by mandatory statutory copyright law (in particular respecting the non-waivable core of moral rights under **AT *UrhG* §§ 19-21** and **DE *UrhG* §§ 12-14**, including attribution and protection against gross distortion where mandatory), You agree not to exercise waivable moral-right objections in a manner that would prevent ordinary technical modification, integration, relicensing, or redistribution of Your Contributions as part of the Work.

3. **Grant of Patent License.**
   Subject to the terms of this Agreement, You hereby grant to the Beneficiary and to recipients of the Work distributed by the Beneficiary a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable patent license to make, have made, use, offer to sell, sell, import, and otherwise transfer the Work, where such license applies only to those patent claims licensable by You that are necessarily infringed by Your Contribution(s) alone or by combination of Your Contribution(s) with the Work.

4. **Originality & Third-Party Hygiene.**
   You represent that:
   - Each Contribution is your original creation (or you have full legal authority to submit it under these terms).
   - Your Contribution introduces **zero external crates** in `Cargo.toml`/`Cargo.lock` and **zero GPL/AGPL/SSPL code** in the Nullplane Rust core or contributed source files (this restriction applies strictly to the Rust core and contributed source, and does not restrict dynamic linking against system or upstream **Qt 6** (`LGPL-3.0-only`) runtime libraries in the optional `desktop/` companion).
   - If your employer(s) have rights to intellectual property that you create, you have received permission to make Contributions on behalf of that employer, or your employer has waived such rights.

5. **Corporate Contributors (Schedule Note).**
   If You are contributing on behalf of a corporation, company, or other legal entity (or if your employment contract vests rights in your employer, including software created within the scope of employment under § 40b Austrian *UrhG* / § 69b German *UrhG*), an authorized corporate signatory must submit a **Corporate Contributor Schedule** listing the legal entity name, registered address, authorized representative, and the GitHub handles / email addresses of designated employee contributors to [legal@nullplane.dev](mailto:legal@nullplane.dev) prior to merge.

6. **No Warranty.**
   Except as stated above, Contributions are provided on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.

7. **Severability, Governing Law & Jurisdiction.**
   If any provision of this Agreement is held invalid, unenforceable, or formally defective under applicable law (including **ABGB § 878**), the remaining provisions shall remain in full force and effect, and the defective provision shall be deemed replaced by a valid provision coming closest to the intended legal and economic purpose. This Agreement shall be governed by and construed in accordance with the substantive laws of the **Republic of Austria**, excluding its conflict-of-law rules and expressly excluding the **UN Convention on Contracts for the International Sale of Goods (UN CISG)**. For individual contributors who qualify as consumers under mandatory EU/EEA law, this choice of law shall not deprive You of the protection afforded by mandatory provisions of the law of Your country of habitual residence pursuant to **Article 6(2) of Regulation (EC) No 593/2008 (Rome I)**, and mandatory statutory consumer jurisdiction rules remain unaffected. For commercial entities and non-consumers, the exclusive place of jurisdiction shall be the competent court in **Vienna, Austria**.

---

### How to Sign

Include the following sign-off trailers in your **pull request description** (enforced automatically by CI; you may also include `Signed-off-by:` in commits via `git commit -s`):

```text
Signed-off-by: Your Real Name <you@example.com>
CLA-Accepted: Nullplane-CLA-v1
```
