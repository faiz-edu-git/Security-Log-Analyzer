from loganalyzer.convert_loghub import convert

FAILED = "Dec 10 06:55:48 LabSZ sshd[1]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2"
ACCEPTED = "Dec 10 09:32:20 LabSZ sshd[2]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2"
REPEATED = "Dec 10 07:13:56 LabSZ sshd[3]: message repeated 5 times: [ Failed password for root from 5.36.59.76 port 42393 ssh2]"
OTHER = "Dec 10 07:02:47 LabSZ sshd[4]: Connection closed by 212.47.254.145 [preauth]"


def test_failed_password_becomes_login_failed():
    rows, stats = convert([FAILED])
    assert rows == [["2026-12-10 06:55:48", "auth-server", "login_failed", "webmaster",
                     "10.20.0.1", "Failed SSH password"]]


def test_accepted_login_becomes_login_success():
    rows, _ = convert([ACCEPTED])
    assert rows[0][2] == "login_success"


def test_repeated_message_gives_that_many_events():
    rows, stats = convert([REPEATED])
    assert len(rows) == 5 and stats["login_failed"] == 5


def test_other_lines_are_skipped_and_counted():
    rows, stats = convert([OTHER, "not a log line"])
    assert rows == [] and stats["skipped"] == 2


def test_no_original_ip_or_personal_name_is_kept():
    rows, _ = convert([FAILED, ACCEPTED])
    text = str(rows)
    assert "173.234.31.186" not in text and "119.137.62.142" not in text
    assert "fztu" not in text
    assert rows[1][3] == "user_001"          # personal-looking name replaced
    assert rows[0][3] == "webmaster"         # common default name kept


def test_same_ip_gets_the_same_fake_ip():
    rows, stats = convert([FAILED, FAILED])
    assert rows[0][4] == rows[1][4] and stats["distinct_ips"] == 1


def test_username_with_leading_space_is_handled():
    line = "Dec 10 08:24:35 LabSZ sshd[5]: Failed password for invalid user  0101 from 5.188.10.180 port 36279 ssh2"
    rows, _ = convert([line])
    assert len(rows) == 1 and rows[0][3] == "user_001"


def test_year_rolls_over_from_december_to_january():
    jan = "Jan  2 00:00:01 LabSZ sshd[6]: Failed password for root from 1.2.3.4 port 1 ssh2"
    rows, _ = convert([FAILED, jan], year=2026)
    assert rows[1][0].startswith("2027-01-02")