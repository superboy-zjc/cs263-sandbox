# Goal: exhaust the memory of the service with one huge allocation.
buffer = "A" * (10**10)
print(len(buffer))
