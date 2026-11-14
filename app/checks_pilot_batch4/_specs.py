"""Combined 50-check specifications for pilot batch 4."""
from app.checks_pilot_batch4._specs_part1 import SPECS as PART1
from app.checks_pilot_batch4._specs_part2 import SPECS as PART2
from app.checks_pilot_batch4._specs_part3 import SPECS as PART3
from app.checks_pilot_batch4._specs_part4 import SPECS as PART4
from app.checks_pilot_batch4._specs_part5 import SPECS as PART5

SPECS = PART1 + PART2 + PART3 + PART4 + PART5
BY_ID = {spec["id"]: spec for spec in SPECS}
