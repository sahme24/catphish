"""How the time a check takes grows with the length of what it reads."""
import time


def growth(run, short, long, times=8):
    """How long one `long` text takes, compared with the same amount of text read as `short`
    ones: about 1 when the time follows the length. `long` is `times` as long as `short`.
    Counts only this thread's own work and keeps the best of a few tries, so a busy
    machine doesn't change it."""
    def best(value, repeat):
        took = []
        for _ in range(3):
            start = time.thread_time()
            for _ in range(repeat):
                run(value)
            took.append(time.thread_time() - start)
        return min(took)
    return best(long, 1) / best(short, times)
