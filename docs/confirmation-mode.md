# Confirmation after restoring a backup

The embedding application sets `ServerConfig::confirmation_mode` from the
store when starting the server and passes a `ConfirmationReleaseSignal` in
`ServerConfig::confirmation_released`. Keep a clone of the signal and await
its `wait()` method to learn when the application may restart the server.
The signal is retained: waiting after it was sent returns immediately.
A server started with confirmation mode off never sends it.

The startup mode stays fixed until the server ends. Releasing the store's
persisted mode does not enable changes on the running server. The application
owns the restart and the suspension of its background work.
Suspend background writers, including resumed customer deletions, before a
release. The release holds a shared store lock; a queued writer can block later
readers and prevent queries from progressing until the release finishes.

## Admission

In confirmation mode, every mutation is refused except `answerSensor`,
`confirmSensors`, `setEndpointActiveList` and `releaseConfirmationMode`.
The check covers every mutation operation in the document, including operations
that are not selected, aliases, inline fragments and named fragments. A mixed
document is refused as a whole before any resolver runs. Adding a mutation
requires no new check: it is refused unless explicitly excepted.

The GraphQL error has `extensions.code: "CONFIRMATION_MODE"`. HTTP answers
with status 409 and the GraphQL response body. WebSocket operations carry the
same GraphQL error. Queries and subscriptions run as usual.

All ingress routes, including future ones mounted on the ingress router,
authenticate first and then refuse with HTTP 409 and this JSON body before
reading the body or calling a receiver:

```json
{
  "error": "the restored data must be confirmed before changes are allowed",
  "code": "CONFIRMATION_MODE"
}
```

Missing or invalid authentication still produces HTTP 401. With the startup
mode off, admission and uploads behave as before.

The maintenance gate is independent. It also covers the four excepted
mutations. A closed gate takes precedence and returns `MAINTENANCE` (HTTP 503).
Releasing confirmation mode neither opens nor closes that gate.

## Reading and answering

System Administrators can read:

- `restoreRecord`: `restoredAt`, `backupTakenAt` and the persisted
  `confirmationMode`, or null if the store was never restored.
- `sensorConfirmations`: every sensor given by a node, its `customerId`,
  `customerDeletionInProgress` and its optional `answer { kind movedAt }`.

A customer is being deleted if any result of its deletion job is not
`Succeeded`, including a stopped or failed job. Unreadable records, answers,
marks and deletion jobs produce errors; they never stand for absent data.

System Administrators answer one sensor with:

```graphql
mutation {
  answerSensor(
    sensor: "sensor-name"
    answer: MOVED
    movedAt: "2026-12-01T00:00:00Z"
  )
}
```

`CORRECT` has no move time. `MOVED` accepts an optional `movedAt`. An answer
can be replaced until release begins. The store decides whether each answer
is allowed; the web API maps its refusals to these `extensions.code` values:

| Code | Meaning |
| --- | --- |
| `CONFIRMATION_MODE_OFF` | The mode is off or no restore record exists. |
| `SENSOR_NOT_FOUND` | No node gives the sensor. |
| `SENSOR_MOVE_BEFORE_BACKUP` | The move predates the restored data. |
| `SENSOR_MOVE_IN_FUTURE` | The store refused a future move time. |
| `CONFIRMATION_RELEASE_IN_PROGRESS` | Release prevents replacing an answer. |
| `SENSOR_ANSWER_INVALID` | The answer or time range is invalid. |
| `CONFIRMATION_SENSORS_UNANSWERED` | See all names in `extensions.sensors`. |

Move times must also fit the store's signed 64-bit nanosecond representation.
A future time outside that range (for example, in 2500) produces
`SENSOR_ANSWER_INVALID`; a representable future time (for example, in 2200)
produces `SENSOR_MOVE_IN_FUTURE` when refused by the store.

`confirmSensors` answers `CORRECT` for unanswered sensors except those whose
customers are being deleted. It returns the names it omitted. It preserves
existing answers, including concurrent individual answers. Omitted sensors
can still be answered individually.

## Release and marked sensors

`releaseConfirmationMode` applies the answers through `review-database` and
returns true. An unanswered-sensor refusal changes nothing and sends no signal.
Other failures return errors without a signal and can be retried. Repeating a
successful release succeeds, including on a server restarted with the mode off.

Once started, a release runs to its end even if its client disconnects. Closing
the maintenance gate waits for that work, while queries can continue. Canceling
a WebSocket operation abandons its response even if the connection stays open,
so cancellation does not hold up the release signal. Following success on a
server started in confirmation mode, the signal waits until the
response has been flushed through the transport or the client has departed.
An application may shut down the server as soon as the signal arrives; the
connected client still receives the complete response. For WebSockets the
response is flushed before signalling. For HTTP, acknowledgments follow the
response bytes through transport buffers, including HTTP/2 flow control, and
wait for the connection's TLS flush or closure. The normal shutdown deadline
applies in either mode, so unrelated stalled connections cannot prevent restart.
The three confirmation mutations log the caller; release also logs its outcome
from the owned worker, even if the client has disconnected.

`markedSensors { sensor customerId since }` lists sensors that belong to nobody
until their nodes change customer. `customerId` is the customer of the node,
and `since` is the start of the unowned period. This query works in either
mode, including after release and restart. System Administrators see every
mark; Security Administrators see only nodes of their customers. Other roles
cannot read marks.
