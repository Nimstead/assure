import pytest
from conftest import shard


def test_shards_split_the_tests_with_none_lost_or_run_twice():
    items = list(range(11))
    parts = [shard(items, f"{k}/3")[0] for k in (1, 2, 3)]
    assert sorted(sum(parts, [])) == items
    assert parts[0] == [0, 3, 6, 9]
    assert shard(items, "2/3")[1] == [i for i in items if i not in parts[1]]


def test_no_shard_runs_everything():
    assert shard([1, 2], "") == ([1, 2], [])


@pytest.mark.parametrize("spec", ["0/2", "3/2", "1/0"])
def test_a_shard_outside_its_count_is_refused(spec):
    with pytest.raises(ValueError):
        shard([1], spec)
