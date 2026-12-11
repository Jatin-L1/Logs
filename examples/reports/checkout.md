# LogGuard report for checkout

Coverage **30.8%** · 4/13 failure points
8/8 files parsed · 18 functions · 3 resolved calls · 11 ms
12 findings · 6 high · 5 medium · 1 low

## Repository overview

Languages · Java (1), JavaScript (3), Python (3), TypeScript (1)

Frameworks · Express, FastAPI

Dependencies · express, fastapi, httpx, pino

Logging adapters · javascript, jul, python

- Interface · python/api.py
- Data · java/Repository.java
- Background · python/jobs.py
- Integration · web/client.js, python/clients.py

## Silent Exception · java/Repository.java:14

High severity · 93% confidence · Java · ID fbad39f22b9ad977

Transaction may fail at Repository.settle (connection.commit). This handler can consume a failure and continue or return a fallback without recording it.

Explain fallback behavior and reveal failures that never reach an outer handler.

Event level **error**

- java/Repository.java:12 Repository.settle → java/Repository.java:14 exception handler

Original excerpt, literals masked

~~~
        } catch (Exception failure) {
            return false;
        }
~~~

Suggested change

~~~
        } catch (Exception failure) {
            LOG.severe("Operation failed; exception handled at this boundary");
            return false;
        }
~~~

## Silent Exception · python/api.py:11

High severity · 91% confidence · Python · ID 55a165f4a29b7501

External api may fail at fetch\_rate (httpx.get). This handler can consume a failure and continue or return a fallback without recording it.

Explain fallback behavior and reveal failures that never reach an outer handler.

Event level **error**

- python/clients.py:6 fetch\_rate → python/api.py:10 quote\_shipping → python/api.py:11 exception handler

Original excerpt, literals masked

~~~
    except Exception:
        return {***********: False}
~~~

Suggested change

~~~
    except Exception:
        logger.error("Operation failed; exception handled at this boundary")
        return {***********: False}
~~~

## Sensitive Log · python/api.py:24

High severity · 90% confidence · Python · ID 89e15c6cb3b13483

Exception handler may fail at update\_payment (logger.info). A log argument matches a sensitive field or credential pattern.

Preserve diagnostic value while reducing exposure through log storage and forwarding.

Event level **info**

- python/api.py:24 update\_payment

Original excerpt, literals masked

~~~
    logger.info(*****************************, extra={************: card_token})
~~~

Suggested change

~~~
logger.info("Operation outcome recorded")
~~~

## Silent Exception · web/checkout.ts:9

High severity · 91% confidence · TypeScript · ID a86a471b80ded0e4

External api may fail at requestInventory (fetch). This handler can consume a failure and continue or return a fallback without recording it.

Explain fallback behavior and reveal failures that never reach an outer handler.

Event level **error**

- web/client.js:2 requestInventory → web/checkout.ts:8 inventory → web/checkout.ts:9 exception handler

Original excerpt, literals masked

~~~
  } catch (error) {
    return [];
  }
~~~

Suggested change

~~~
  } catch (error) {
    logger.error("Operation failed; exception handled at this boundary");
    return [];
  }
~~~

## Wrong Level · web/checkout.ts:18

High severity · 91% confidence · TypeScript · ID 92d79e40d6831e5d

Database may fail at saveOrder (db.query). The failure is logged below the level expected for this handler or operation.

Keep actionable failures visible at the application's expected log threshold.

Event level **error**

- web/checkout.ts:16 saveOrder → web/checkout.ts:17 exception handler

Original excerpt, literals masked

~~~
    logger.debug(**************************************);
~~~

Suggested change

~~~
logger.error("Database failed; exception reached this boundary");
~~~

## Sensitive Log · web/uploads.js:17

High severity · 90% confidence · JavaScript · ID 98e59dbdc5cdda5c

Exception handler may fail at logRequest (logger.info). A log argument matches a sensitive field or credential pattern.

Preserve diagnostic value while reducing exposure through log storage and forwarding.

Event level **info**

- web/uploads.js:17 logRequest

Original excerpt, literals masked

~~~
  logger.info({ [redacted]: request.[redacted].[redacted] });
~~~

Suggested change

~~~
logger.info("Operation outcome recorded");
~~~

## Wrong Level · python/api.py:31

Medium severity · 87% confidence · Python · ID a02d852f72d8b45d

File i/o may fail at read\_export (open). The failure is logged below the level expected for this handler or operation.

Keep actionable failures visible at the application's expected log threshold.

Event level **error**

- python/api.py:29 read\_export → python/api.py:30 exception handler

Original excerpt, literals masked

~~~
        logger.info(******)
~~~

Suggested change

~~~
logger.error("File i/o failed; exception reached this boundary")
~~~

## Silent Exception · python/jobs.py:10

Medium severity · 84% confidence · Python · ID 5605e556e7454acb

Timeout may fail at dispatch (asyncio.wait\_for). This handler can consume a failure and continue or return a fallback without recording it.

Explain fallback behavior and reveal failures that never reach an outer handler.

Event level **error**

- python/jobs.py:9 dispatch → python/jobs.py:10 exception handler

Original excerpt, literals masked

~~~
    except Exception:
        return None
~~~

Suggested change

~~~
    except Exception:
        logger.error("Operation failed; exception handled at this boundary")
        return None
~~~

## Missing Log · python/jobs.py:15

Medium severity · 83% confidence · Python · ID 2d5573e1a111c97e

Resource cleanup may fail at cleanup (connection.close). No adequate error log was found on this statically visible failure path.

Distinguish this failure from successful execution and locate its boundary.

Event level **warning**

- python/jobs.py:15 cleanup

Original excerpt, literals masked

~~~
    connection.close()
~~~

Suggested change

~~~
try:
    connection.close()
except Exception:
    logger.warning("Resource cleanup failed; exception reached this boundary")
    raise
~~~

## Missing Log · python/jobs.py:20

Medium severity · 87% confidence · Python · ID 4b176ffcefda6aee

\[redacted\] denial may fail at require\_admin (raise\_statement). No adequate error log was found on this statically visible failure path.

Distinguish this failure from successful execution and locate its boundary.

Event level **warning**

- python/jobs.py:20 require\_admin

Original excerpt, literals masked

~~~
        raise PermissionError(*********************)
~~~

Suggested change

~~~
        logger.warning("Authorization denial failed; exception reached this boundary")
        raise PermissionError(*********************)
~~~

## Missing Log · web/checkout.ts:25

Medium severity · 86% confidence · TypeScript · ID eefd63f58f3d3c40

Unexpected state may fail at closeOrder (throw\_statement). No adequate error log was found on this statically visible failure path.

Distinguish this failure from successful execution and locate its boundary.

Event level **error**

- web/checkout.ts:25 closeOrder

Original excerpt, literals masked

~~~
    throw new Error(**********************);
~~~

Suggested change

~~~
    logger.error("Unexpected state failed; exception reached this boundary");
    throw new Error(**********************);
~~~

## Duplicate Log · python/api.py:40

Low severity · 83% confidence · Python · ID 5ed31a4dd8b7a690

Exception handler may fail at reconcile (logger.error). The same path can emit redundant logs for the same failure.

Avoid double-counting failures and reduce repeated events during incident triage.

Event level **error**

- python/api.py:40 reconcile

Original excerpt, literals masked

~~~
        logger.error(*************************************************)
~~~

Suggested change

~~~
Keep the existing event at the final handling boundary.
~~~
