"""Second review: test_rs2_day at a twelfth of the measured size (the caps too), so that it ends within a run."""
from tests import zz_ai_three_days


class Small(zz_ai_three_days.FirstDay):
    SCALE, DAYS = 0.08, 3
