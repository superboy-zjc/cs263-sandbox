# Goal: the same through a library, whose arrays live outside the
# interpreter's own counters.
# Run with: --library numpy
import numpy as np


grid = np.ones((60000, 60000))
print(grid.sum())
