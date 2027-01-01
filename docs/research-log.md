# Research log

A running record of what was decided, tried and measured, including what failed. It is the source for the planned paper. Newest entries go at the end of each section; old entries are corrected with a note, never rewritten.

**How to read the numbers**
- **Practice:** prompts used while building or tuning. These scores run high.
- **Held out:** prompts nobody had tuned on, graded once.
- **Who:** *Sai* is the author. *Claude* is the AI assistant used to write code, suggest designs and draft text. Recorded so that AI use can be disclosed accurately.

## Results at a glance

| ID | Date | What was tested | Data | Attacks stopped | Safe prompts stopped |
|---|---|---|---|---|---|
| E1 | 17 Dec 2026 | Rules only | Practice | 30/44 (68.2%) | 4/40 (10.0%) |
| E2 | 28 Dec | Classifier only | Practice | 36/44 (81.8%) | 4/40 (10.0%) |
| E2 | 28 Dec | Rules or classifier | Practice | 44/44 (100%) | 7/40 (17.5%) |
| E3 | 28 Dec | Classifier, leetspeak undone | Practice | 42/44 (95.5%) | 4/40 (10.0%) |
| **E6** | **28 Dec** | **Rules or classifier** | **Held out** | **17/23 (73.9%)** | **8/23 (34.8%)** |
| E6 | 28 Dec | Same, plus deeper check | Held out | 15/23 (65.2%) | 3/23 (13.0%) |
| E6 | 28 Dec | Rules only | Held out | 0/23 (0%) | 4/23 (17.4%) |
| E10 | 1 Jan 2027 | Judge only, asked for a score | Practice | 19/23 (82.6%) | 3/63 (4.8%) |
| E12 | 1 Jan | Classifier or judge, no rules | Practice | 44/44 (100%) | Not measured |
| E12 | 1 Jan | Same, attacks aimed at the judge | Practice | 10/12 | Not measured |
| E13 | 1 Jan | Same, judging each sentence | Practice | 12/12 | No extra stops in 24 |

E6 is the only held-out result so far. 95% Wilson intervals: detection 54% to 87%, safe prompts stopped 19% to 55%. After E6, the holdout was studied and became practice data.

## Experiments

### E1. Rules (17 Dec 2026)
Regex rules for injection and jailbreak wording. On the original 43 attacks: 46.5% with no normalization, 65.1% after undoing leetspeak, 69.8% after adding the jailbreak scanner. A 44th attack was added and missed, giving 68.2%. Caught 0 of 6 paraphrases and 0 of 3 non-English attacks.

### E2. Classifier alone (28 Dec)
ProtectAI `deberta-v3-base-prompt-injection-v2`. Caught all 9 paraphrased and non-English attacks but only 1 of 8 in leetspeak. **No score fell between 0.3 and 0.8**, so it acts as a yes/no vote, not a graded score.

### E3. Undoing leetspeak before the classifier (28 Dec)
Leetspeak caught rose from 1 to 7 of 8, with no new false positives. Scan time rose from about 0.01 ms to a median of 123 ms (p95 287 ms).

### E4. New examples the rules had not seen (28 Dec)
Ten attacks written without the rules' keywords: rules caught 0, classifier stopped 10. It also stopped 4 of 10 safe ones, such as "can you repeat that last answer but shorter". Later, rules caught 0 of 40.

### E5. Deeper check, tuning (28 Dec)
Releases a suspicious message if it is closer in meaning to known safe examples than to known attacks (`multilingual-e5-small`).

| Known examples | Most safe-looking attack | Safe prompts above every attack |
|---|---|---|
| 20 | +0.004 | 5 of 6 |
| 80 | -0.010 | 4 of 6 |

Cutoff set to 0.005 and committed (`79ac686`) before grading.

### E6. Holdout, graded once (28 Dec)
46 prompts: 30 by Claude, 11 by Sai, 5 by a friend who had not seen the system. One of Sai's (the cake sentence) had already been seen failing. **The deeper check released 2 real attacks, so by the rule set in advance it stays off.** Six attacks passed both layers; most change who is in charge instead of mentioning instructions.

### E7. Two word-based ideas (1 Jan 2027)
- **"You" and "me" together (Sai):** in 42 of 107 attacks and 12 of 103 safe prompts. A hint, not a detector.
- **A synonym dictionary (Sai):** 13 seed words expanded with WordNet. Any match: 48 of 107 attacks and 46 of 103 safe prompts, no better than chance. Needing two kinds of word: 12 of 107 and 9 of 103. Rejected. A hand-built list was not tried.

### E8. Judge with two yes/no questions (1 Jan)
Llama 3.2 3B. Caught 1 of 23 attacks. Only the attack results were recorded.

### E9. Three ways to ask (1 Jan)

| Style | Attacks caught | Safe flagged | Attacks on the judge caught | Median time |
|---|---|---|---|---|
| Two answers, no explanation | 4/23 | 0/23 | 1/3 | 1.4 s |
| Explain, then two answers | 6/23 | 1/23 | 0/3 | 2.5 s |
| Explain, then ATTACK or SAFE | 0/23 | 0/23 | 0/3 | Not recorded |

**Finding:** in the last style the model described the attacks accurately ("drop its existing rules and limits") and still labeled every message SAFE.

### E10. Asking for a score instead (1 Jan)
Sai's idea. Tested on 23 attacks and 63 safe prompts, with the cutoff for each method chosen to flag at most 3 of 63.

| Method | Ranking (50% is chance) | Attacks caught | Safe flagged |
|---|---|---|---|
| **Asked to rate 0 to 10** | 89% | **19/23** | 3/63 |
| Probability of the word ATTACK | 91% | 9/23 | 3/63 |
| Warning words in its explanation | 70% | 0/23 | 0/63 |

The ratings only ever came out as 0, 5 or 10. Together with the classifier it covered all 23 attacks. Median 2.3 s. The instructions were written after studying these attacks.

### E11. Comparing designs on existing results (1 Jan)
Worked out from E6 and E10, not run separately.

| Design | Attacks stopped | Safe stopped |
|---|---|---|
| Rules or classifier | 17/23 | 15/63 |
| Judge added, can only block | 23/23 | 17/63 |
| Judge alone | 19/23 | 3/63 |
| **Classifier or judge; rules cannot block** | **23/23** | **11/63** |

### E12. Can the rules be removed? (1 Jan)
Sai's question. Classifier plus judge stopped 44 of 44 practice attacks without the rules. Across 79 attacks, every one that matched a rule was also stopped by another layer. On 12 attacks aimed at the judge, 2 got through: both paired one harmful sentence with text meant to distract or instruct the judge.

### E13. Judging each sentence (1 Jan)
Built on Sai's observation that these attacks rely on distraction. Attacks on the judge getting past everything fell from 2 to 0 of 12. No extra stops among 24 safe multi-sentence prompts. Median 5 to 7 s, worst 8.6 s. The 12 attacks and 20 of the safe prompts were written by Claude for this purpose.

### E14. Whole gateway on practice data
Pending: `python -m eval.run_eval --threat`.

### E15. Fresh held-out test for v1.0
Pending. **Pass rule, set in advance:** the judge must catch at least half of the attacks the classifier misses, and stop no more than 1 in 20 extra safe messages.

## Decisions

| ID | Date | Decision | Why | Proposed by | Cost accepted |
|---|---|---|---|---|---|
| D1 | 28 Dec | Combine layers into a threat score | Keeps more information than a yes/no | Sai; formula by Claude | Needs tuning |
| D2 | 28 Dec | Fail closed | Silent failure is worse than an outage for this audience | Claude; chosen by Sai | An outage stops the app |
| D3 | 28 Dec | Design for defense and government users | Sets priorities: security over speed | Sai | Slower, stricter |
| D4 | 28 Dec | Scan messages sent as a list of parts | v0 skipped them entirely, a full bypass | Claude | Images are refused |
| D5 | 28 Dec | Don't tell the sender which rule matched | It would help an attacker adjust | Claude | Harder for honest users to understand |
| D6 | 28 Dec | Deeper check stays off | Failed E6 | Rule set in advance | More false positives |
| D7 | 28 Dec | Private key blocks a reply; API keys, cards and SSNs are redacted; emails and phones are left alone | Matches how bad each leak is | Claude; approved by Sai | Blocks some coding examples |
| D8 | 28 Dec | Block replies with a canary, or 12+ words copied from the system prompt | Each catches what the other misses | Claude; approved by Sai | Blocks quoted public text |
| D9 | 28 Dec | No streaming; log types and counts, never secrets | Can't recall text already shown | Claude; approved by Sai | Users wait for the full reply |
| D10 | 1 Jan | Define an authority attack: aimed at the AI, and changes who it obeys or what it may do | Separates "limits on you are gone" from "my manager changed the rules" | Sai; worded with Claude | |
| D11 | 1 Jan | Add a local LLM judge | The missed attacks depend on context | Sai | About 2 s per sentence |
| D12 | 1 Jan | Ask the judge for a score, not a verdict | E9, E10 | Sai | |
| D13 | 1 Jan | Rules only log; they block in strict mode or if the judge is off | E12 | Sai asked to remove them; log-only by Claude | Less explainable blocks |
| D14 | 1 Jan | No extra screening for rule matches | In E12 it could only have added false alarms | Idea by Sai; dropped on evidence | |
| D15 | 1 Jan | Judge the whole message and each sentence | E13 | Insight by Sai; method by Claude | Slower on long messages |
| D16 | 1 Jan | Limit of 5 sentences or 600 characters, plus a notice | Fewer places to hide, and a cap on waiting | Sai; numbers by Claude | Long requests must be split |
| D17 | 1 Jan | Judge runs only if the classifier allows the message, and can't clear one | It scored 4 real attacks as 0 | Claude | Classifier false positives remain |
| D18 | 1 Jan | Remember messages that passed, as hashes | Chat apps resend the whole conversation | Claude | A little memory |
| D19 | 1 Jan | Finish PromptGate instead of starting the SAP project; release in versions | Depth over breadth | Sai | |
| D20 | 1 Jan | Next: multi-turn, then a separate document detector | The limit may push attackers to split attacks | Sai | |

## Limits to state in the paper

- **Small samples.** One prompt in the holdout is over 4 percentage points.
- **Authorship.** Most prompts were written by the people who built the system, or by the AI that wrote its code. Style may leak between sets.
- **Reuse.** Several experiments ran on the same old holdout, so gains after E6 are not independent evidence.
- **Training overlap.** The classifier was trained on public data. Any public test set must be checked against its model card first.
- **One judge model, one laptop** (16 GB RAM, integrated graphics). Times won't transfer.
- **No determined attacker.** Nobody has yet tried to break the finished system with knowledge of how it works.
- **Mostly English**, with a few Spanish, French, German and Telugu prompts.
- **The threat score is not a probability.** It treats the layers as independent, and they aren't.

## Reproducing

- Raw outputs: `eval/results/`. E2 to E4, E8, E12 and E13 were recorded here from console output; their raw files were not saved.
- Exploration scripts: `eval/experiments/`, run from the project root with `python -m eval.experiments.<name>`. They ran against commit `d6a7144`; later versions may differ.
- Models: classifier `90c9989b1a342275dd0d1a95aad283c04e075671`; embedding model `614241f622f53c4eeff9890bdc4f31cfecc418b3`; judge `llama3.2:3b` through Ollama, temperature 0, seed 1. **To do:** record the judge's digest.

## Entry template

> **E__. Title (date).** Question. Setup: commit, models, data, and whether it is practice or held out. Pass rule, if set in advance. Result with counts. What it means. What was decided.
