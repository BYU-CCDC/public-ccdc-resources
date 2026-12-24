# Kudos merge tests

End-to-end test for **Merge drafts**: drives the real page in a browser as a lead and two
teammates trading saved drafts, then checks what the merge did.

```sh
python3 tests/serve.py 8765 &          # from the repo root
google-chrome --headless=new --user-data-dir=/tmp/kudos-test-profile \
  http://127.0.0.1:8765/tests/e2e.html
cat tests/results.json                  # written when the run finishes
```

Or open `http://127.0.0.1:8765/tests/e2e.html` in a normal browser and watch it run.
Add `?stop` to halt right after the conflicting merge, to look at the conflict view.

## Templates check

`templates.html` applies every variant with the sample hosts and checks that each section gets a card,
headings and tables render, prompts are counted, off sections render when ticked, and `.docx` export works.
Run it the same way; `?v=type/variant,type/variant` checks only those.

## Examples check

`presets.html` opens every example in `presets.js`: the type and variant show **Example Available**, the pop-up shows
the label and its tables, **Start from this example** puts the example text into the preview, and `.docx` export works.
Run it the same way; `?v=type/variant,...` checks only those.

## Appendix check

`appendix.html` adds a section and an appendix and checks the appendix prints after the sign-off, that ticking **Appendix**
moves a section there and back, that it survives a reload, and that `.docx` export works.

## Add-table check

`table.html` clicks **+ Add table** (next to **+ Add section**), fills the new table section, and checks the preview, `.docx` export, reload, and deleting it with the section's ✕.

## Event section check

`events.html` checks the past-event box at the top of the picker: one card per variant with an `event`, in inject order,
clicking a card selects that variant (with the event badge on the type and variant), and search filters the box.

## Requirements check

`checklist.html` enters inject requirements on the login banner draft and checks matched lines show their heading,
unmatched unticked lines are flagged and warned about on export (Cancel / Export anyway), and a matching section clears it.
