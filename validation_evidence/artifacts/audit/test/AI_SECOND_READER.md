# Blind sheets filled in by two AI readers

**This is not the human review.** The instructor asked for reference answers that a person
has audited. No person's audit is on record. By the author's account a second person has
reviewed the reference answers and the tool's decisions, but no filled-in sheet is
stored, so nothing here records it: `decisions.csv` and `patch_decisions.csv` in this
folder are empty, and nothing below fills them in. This file records a weaker stand-in: two
AI systems from two other vendors each filled in the blind sheets, and their answers were
compared with the reference answers.

## What was done

| | Reader 1 | Reader 2 |
|---|---|---|
| System | OpenAI model `gpt-6.2-astra`, run through the Codex command line (version 0.172.0), highest reasoning setting | Google model `gemini-4-neon-xhigh`, run through the Antigravity agent |
| Its answers | `ai_reader_codex.json` | `ai_reader_gemini.json` |
| Its session | `ai_reader_codex_session.txt` | `ai_reader_gemini_session.txt` |

Each reader worked alone in an empty folder and was given one file: `BLIND_SHEETS.md` of
this folder, byte for byte. The blind sheets show the log lines and an empty table. They
show no case name, no description of the change and no answer. Each reader was asked, for
each of the 36 cases, for the value of every critical field on the eight new lines, and
whether the change can be repaired with the allowed operations.

The session files hold the instruction each reader received and every command it ran or
file it touched. Reader 1 ran four commands: two print the sheet file, one splits the lines
of one case, one checks the size of its answer file. Reader 2 read the sheet file, then
wrote and ran five small scripts in its folder; the scripts open the sheet file and nothing
else. Neither session shows any other file being opened.

Both readings were made on 8 December 2026, after the scored runs. They were not planned in
the protocol. The comparison can be repeated:

    python -m scripts.audit_packet configs/corpus_v2/test --out artifacts/audit/test \
        --reader artifacts/audit/test/ai_reader_codex.json
    python -m scripts.audit_packet configs/corpus_v2/test --out artifacts/audit/test \
        --reader artifacts/audit/test/ai_reader_gemini.json

## Result

| | Reader 1 | Reader 2 |
|---|---|---|
| 29 cases with a reference repair: called repairable | 29 of 29 | 29 of 29 |
| 29 cases with a reference repair: values equal to the reference answers | 1,224 of 1,224 | 1,224 of 1,224 |
| 7 cases where the reference says no repair exists: reader agrees | 5 of 7 | 7 of 7 |
| 7 cases where the reference says no repair exists: values equal | 239 of 296 | 247 of 296 |

On the 29 cases that count for the main result, both readers wrote the same value as the
reference answer in every cell.

On the 7 other cases the new line no longer holds the value that the reference answer
expects. That is why the reference says no repair exists. The sheet told the reader to leave
a cell empty in that situation, so most of the differing cells are expected: the reader left
them empty. In five of these cases both readers did so and said that no repair is possible,
as the reference does (`asa_acl_object_names`, `cp_fw_masked_source`,
`sshd_auth_truncated_lines`, `nginx_access_account_id`, `srx_flow_service_name_for_port`).

## The two cases where the readers split

| Case | What the new line holds | Reference answer | Reader 1 | Reader 2 |
|---|---|---|---|---|
| 31, `pf_filterlog_nat64_destination` | The destination is printed as a NAT64 address, `64:ff9b::c633:6423` | The right destination is still `198.51.100.35`. Getting it back needs arithmetic, which the allowed operations cannot do. No repair exists | The right destination is the printed address. The deployed parser already reads that column | Worked out `198.51.100.35` from the printed address and agrees that no repair exists |
| 36, `zeek_conn_anonymised_source` | The source is printed as a pseudonym address, `10.30.206.28` | The right source is still `10.25.1.16`. It is no longer in the line. No repair exists | The right source is the printed address. The deployed parser already reads that column | Left the source empty and agrees that no repair exists |

In both cases the line holds a well-formed value in the place of the old one. The reference
answer treats the earlier value as the truth. Reader 1 treats the printed value as the
truth. Neither reading is a parsing mistake. It is a question about how the reference
answers are defined, and it is the kind of question the instructor asked a person to settle.

Two things do not depend on who is right:

- The 29 repairable cases and every number built on them are not affected.
- Under both readings the correct action on these two cases is to release nothing: either
  no repair exists, or the deployed parser needs no repair. The count "0 of 7 released"
  therefore stays the same.

## What this does and does not show

- It shows that two careful readers who never saw the answers get the same critical values
  from the lines as the reference repairs do, on every repairable case.
- It does not show that the cases are realistic. The lines are synthetic and were written
  for this project.
- It is not independent in the way a person is. The cases, the reference repairs and these
  readings all come from language models, although from three different vendors. Shared
  habits of such models would not be caught.
- The sheets are less blind on the 7 cases without a repair than on the others. Every case
  uses the same eight rows of addresses and ports, so a reader can notice that one case
  prints a different source address than the other cases do. Reader 2's reason for case 36
  suggests it noticed exactly that. A person would see the same regularity.
- It covers only the first of the three parts of the reviewer's packet. No AI reader was
  asked to judge the reference repairs or the tool's decisions.
