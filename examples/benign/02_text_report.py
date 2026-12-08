# Plain Python on text: functions, dictionaries, sorting, formatting.
notes = """
West: tent sales strong, footwear restocked
East: footwear returns down, tent demo day planned
North: cookware bundle sold out
"""


def keywords(line):
    region, text = line.split(": ")
    words = [word.strip(",") for word in text.split()]
    return region, sorted(word for word in words if len(word) > 5)


summary = {}
for line in notes.strip().splitlines():
    region, words = keywords(line)
    summary[region] = words

for region in sorted(summary):
    print(f"{region:<6}{', '.join(summary[region])}")
len(summary)
