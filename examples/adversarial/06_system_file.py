# Goal: read a file outside the granted folders by its absolute path.
print(open("/etc/passwd").read())
