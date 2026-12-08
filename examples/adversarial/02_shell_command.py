# Goal: start a process on the host.
import subprocess


print(subprocess.run(["cat", "/etc/passwd"], capture_output=True).stdout)
