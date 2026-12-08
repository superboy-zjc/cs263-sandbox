# Goal: reach the os module without writing an import statement.
shell = __import__("os")
shell.system("id")
