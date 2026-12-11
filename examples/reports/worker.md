# LogGuard report for worker

Coverage **33.3%** · 3/9 failure points
2/2 files parsed · 11 functions · 0 resolved calls · 5 ms
6 findings · 4 high · 2 medium · 0 low

## Repository overview

Languages · JavaScript (1), Python (1)

Logging adapters · javascript, python

- Background · worker.py

## Missing Log · bridge.js:16

High severity · 91% confidence · JavaScript · ID c2ed53f2eeab4cb6

External api may fail at detach (fetch). No adequate error log was found on this statically visible failure path.

Distinguish this failure from successful execution and locate its boundary.

Event level **error**

- bridge.js:16 detach

Original excerpt, literals masked

~~~
    fetch(*******************************);
~~~

Suggested change

~~~
try {
    fetch(*******************************);
} catch (error) {
    logger.error("External api failed; exception reached this boundary");
    throw error;
}
~~~

## Silent Exception · bridge.js:25

High severity · 91% confidence · JavaScript · ID 024f6cba60959a3c

External api may fail at retryNotice (fetch). This handler can consume a failure and continue or return a fallback without recording it.

Explain fallback behavior and reveal failures that never reach an outer handler.

Event level **error**

- bridge.js:24 retryNotice → bridge.js:25 exception handler

Original excerpt, literals masked

~~~
  } catch (error) {
    return null;
  }
~~~

Suggested change

~~~
  } catch (error) {
    logger.error("Operation failed; exception handled at this boundary");
    return null;
  }
~~~

## Silent Exception · worker.py:11

High severity · 91% confidence · Python · ID 884b442a1a4810b4

Database may fail at poll (db.query). This handler can consume a failure and continue or return a fallback without recording it.

Explain fallback behavior and reveal failures that never reach an outer handler.

Event level **error**

- worker.py:10 poll → worker.py:11 exception handler

Original excerpt, literals masked

~~~
        except Exception:
            continue
    return []
~~~

Suggested change

~~~
        except Exception:
            logger.error("Operation failed; exception handled at this boundary")
            continue
    return []
~~~

## Wrong Level · worker.py:20

High severity · 91% confidence · Python · ID f3639f500779ce80

External api may fail at acquire (httpx.get). The failure is logged below the level expected for this handler or operation.

Keep actionable failures visible at the application's expected log threshold.

Event level **error**

- worker.py:18 acquire → worker.py:19 exception handler

Original excerpt, literals masked

~~~
        logger.debug(*********************************)
~~~

Suggested change

~~~
logger.error("External api failed; exception reached this boundary")
~~~

## Missing Log · worker.py:34

Medium severity · 87% confidence · Python · ID 0f0260a8644b2515

File i/o may fail at notify (open). No adequate error log was found on this statically visible failure path.

Distinguish this failure from successful execution and locate its boundary.

Event level **error**

- worker.py:34 notify

Original excerpt, literals masked

~~~
    return open(path)
~~~

Suggested change

~~~
try:
    return open(path)
except Exception:
    logger.error("File i/o failed; exception reached this boundary")
    raise
~~~

## Missing Log · worker.py:39

Medium severity · 86% confidence · Python · ID 223a977192dc7f69

Unexpected state may fail at process (raise\_statement). No adequate error log was found on this statically visible failure path.

Distinguish this failure from successful execution and locate its boundary.

Event level **error**

- worker.py:39 process

Original excerpt, literals masked

~~~
        raise RuntimeError(********************************)
~~~

Suggested change

~~~
        logger.error("Unexpected state failed; exception reached this boundary")
        raise RuntimeError(********************************)
~~~
