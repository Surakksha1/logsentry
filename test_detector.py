from detector import parse_lines, find_bruteforce, find_spraying


def make_line(time, user, ip, status="FAILED"):
    return f"2026-11-22 {time} LOGIN user={user} ip={ip} status={status}"


def test_fast_burst_is_flagged():
    lines = [
        make_line("10:00:00", "admin", "10.0.0.1"),
        make_line("10:00:10", "root", "10.0.0.1"),
        make_line("10:00:20", "test", "10.0.0.1"),
        make_line("10:00:30", "guest", "10.0.0.1"),
        make_line("10:00:40", "admin", "10.0.0.1"),
    ]
    assert find_bruteforce(parse_lines(lines)) == ["10.0.0.1"]


def test_failures_spread_over_an_hour_not_flagged():
    lines = [
        make_line("10:00:00", "bob", "10.0.0.2"),
        make_line("10:15:00", "bob", "10.0.0.2"),
        make_line("10:30:00", "bob", "10.0.0.2"),
        make_line("10:45:00", "bob", "10.0.0.2"),
        make_line("11:00:00", "bob", "10.0.0.2"),
    ]
    assert find_bruteforce(parse_lines(lines)) == []


def test_below_threshold_not_flagged():
    lines = [
        make_line("10:00:00", "bob", "10.0.0.3"),
        make_line("10:00:10", "bob", "10.0.0.3"),
        make_line("10:00:20", "bob", "10.0.0.3"),
        make_line("10:00:30", "bob", "10.0.0.3"),
    ]
    assert find_bruteforce(parse_lines(lines)) == []


def test_successful_logins_not_counted():
    lines = [
        make_line("10:00:00", "bob", "10.0.0.4", "SUCCESS"),
        make_line("10:00:10", "bob", "10.0.0.4", "SUCCESS"),
        make_line("10:00:20", "bob", "10.0.0.4", "SUCCESS"),
        make_line("10:00:30", "bob", "10.0.0.4", "SUCCESS"),
        make_line("10:00:40", "bob", "10.0.0.4", "SUCCESS"),
    ]
    assert find_bruteforce(parse_lines(lines)) == []


def test_threshold_can_be_changed():
    lines = [
        make_line("10:00:00", "bob", "10.0.0.5"),
        make_line("10:00:10", "bob", "10.0.0.5"),
        make_line("10:00:20", "bob", "10.0.0.5"),
    ]
    events = parse_lines(lines)
    assert find_bruteforce(events, threshold=5) == []
    assert find_bruteforce(events, threshold=3) == ["10.0.0.5"]


def test_password_spraying_is_flagged():
    lines = [
        make_line("10:00:00", "alice", "10.0.0.6"),
        make_line("10:05:00", "bob", "10.0.0.6"),
        make_line("10:10:00", "carol", "10.0.0.6"),
        make_line("10:15:00", "dave", "10.0.0.6"),
        make_line("10:20:00", "eve", "10.0.0.6"),
    ]
    assert find_spraying(parse_lines(lines)) == ["10.0.0.6"]


def test_same_user_many_times_is_not_spraying():
    lines = [
        make_line("10:00:00", "bob", "10.0.0.7"),
        make_line("10:05:00", "bob", "10.0.0.7"),
        make_line("10:10:00", "bob", "10.0.0.7"),
        make_line("10:15:00", "bob", "10.0.0.7"),
        make_line("10:20:00", "bob", "10.0.0.7"),
    ]
    assert find_spraying(parse_lines(lines)) == []


def test_bad_lines_are_skipped():
    lines = [
        "this is a broken line",
        make_line("10:00:00", "bob", "10.0.0.8"),
    ]
    assert len(parse_lines(lines)) == 1