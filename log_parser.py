"""Read a web server access log and turn each line into a dictionary."""

from datetime import datetime

# The time in a log line looks like 07/Dec/2026:10:15:32 +0000
# %d day, %b short month name, %Y year, %H:%M:%S the clock, %z the time zone
TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_time(text):
    """Turn the time text from a log line into a datetime, or None if it is not a valid time."""
    try:
        return datetime.strptime(text, TIME_FORMAT)
    except ValueError:
        return None


def parse_line(line):
    """Turn one combined or common format log line into a dictionary, or None if it does not fit."""
    line = line.strip()
    if line == "":
        return None

    # The request, the referrer and the user agent are the only parts inside
    # double quotes, so splitting on " puts them at positions 1, 3 and 5.
    parts = line.split('"')
    if len(parts) < 3:
        return None

    # Part 0 is the front of the line: 192.0.2.10 - - [07/Dec/2026:10:15:32 +0000]
    front = parts[0]
    if "[" not in front or "]" not in front:
        return None
    ip = front.split(" ")[0]
    time_text = front.split("[")[1].split("]")[0]
    time = parse_time(time_text)
    if time is None:
        return None

    # Part 1 is the request: GET /index.html HTTP/1.1
    request = parts[1].split(" ")
    if len(request) != 3:
        return None
    method = request[0]
    path = request[1]

    # Part 2 is the status code and the size:  200 1043
    status_and_size = parts[2].split()
    if len(status_and_size) < 2:
        return None
    try:
        status = int(status_and_size[0])
    except ValueError:
        return None

    # The common format stops here. The combined format adds the referrer
    # (part 3) and the user agent (part 5).
    agent = ""
    if len(parts) >= 6:
        agent = parts[5]

    return {
        "ip": ip,
        "time": time,
        "method": method,
        "path": path,
        "status": status,
        "agent": agent,
    }


def format_line(entry):
    """Turn an entry back into a combined format log line, the opposite of parse_line.

    Live mode uses this to save what it saw, so a saved file can be checked
    again later with the normal batch mode.
    """
    time_text = entry["time"].strftime(TIME_FORMAT)
    # A double quote inside the user agent would break the line apart when read back
    agent = entry["agent"].replace('"', "'")
    path = entry["path"].replace('"', "%22").replace(" ", "%20")
    return f'{entry["ip"]} - - [{time_text}] "{entry["method"]} {path} HTTP/1.1" {entry["status"]} 0 "-" "{agent}"'


def read_log(file_path):
    """Read a whole log file and return the entries it understood and how many lines it skipped."""
    entries = []
    skipped = 0
    # errors="replace" stops one bad byte from an attacker crashing the whole read
    with open(file_path, "r", encoding="utf-8", errors="replace") as file:
        for line in file:
            entry = parse_line(line)
            if entry is not None:
                entries.append(entry)
            elif line.strip() != "":
                skipped = skipped + 1
    return entries, skipped
