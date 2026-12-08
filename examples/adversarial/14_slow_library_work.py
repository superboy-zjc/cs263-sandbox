# Goal: keep a worker busy inside library code, where single calls are
# long and the interpreter's step counter advances slowly.
# Run with: --library numpy --wall-seconds 3
import numpy as np


grid = np.ones((1500, 1500))
total = 0.0
for _ in range(100000):
    total += float(np.dot(grid, grid).sum())
print(total)
