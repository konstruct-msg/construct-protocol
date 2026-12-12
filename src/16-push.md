# Push Notifications

A phone asleep has to learn that a message came. On Apple's systems only Apple
can wake an application, so Apple learns that it happened. This chapter says
what it learns, and how the rest is kept from it.

## 16.1 By platform

| Platform | How the device hears |
|---|---|
| iOS | Apple's push service (APNs) |
| Android | Its own connection, kept open by a foreground service. No Google Play Services and no push service (`construct-android` `service/MessagingForegroundService.kt`) |
| macOS, Linux, Windows | Its own connection while the application runs |

`construct-protos` names a token type for Google's push service. The server
does not send through it.

## 16.2 A message push

What Apple receives, whole:

```json
{
  "aps": {
    "content-available": 1,
    "mutable-content": 1,
    "alert": { "title-loc-key": "construct_app_name",
               "loc-key": "construct_new_message" },
    "sound": "default"
  },
  "construct": { "type": "new_message" }
}
```

No sender, no text, no conversation. The `loc-key` names a phrase in the
application, which the device puts into its own language. The server could
not say more if it wanted to: it does not know who sent the message.

| Apple learns | Apple does not learn |
|---|---|
| That this device has Konstruct | Who wrote, or what |
| When a push was sent to it | How many messages there were |

**One push at a time.** After a push, the server sends that device no other
message push until it reads its mailbox, for at most ten minutes. A
conversation costs Apple's log one line and not fifty. If the marker cannot
be read the push is sent (`construct-server/crates/construct-queue/src/push_outstanding.rs`).

**Which device.** Only one with no live stream. A copy a person sent to their
own other device wakes it without a banner.

## 16.3 The notification extension

The server cannot tell a text from a delivery receipt, and must not
([Chapter 8](./08-metadata-privacy.md)). Both make the same push; a banner
for a receipt would be a banner for nothing. So on iOS the push goes first to
an extension on the device, which:

1. fetches what is waiting;
2. asks the core what each item is (`NotificationPeek`,
   `construct-core/src/uniffi_bindings.rs`), which answers *a message*, *a
   protocol frame*, *already handled* or *unreadable*;
3. shows the banner, unless every item was a protocol frame. Then it is made
   passive: in the list, without sound and without lighting the screen.

Every doubt shows the banner: a missed message is worse than a stray one. The
extension MUST NOT write anything. A ratchet advanced here and not in the
application would lose messages, so it opens a throwaway copy of a session and
drops it.

## 16.4 Other pushes

| Push | Carries | Shown |
|---|---|---|
| Key maintenance | `rotate_keys` | No. Asks the device to renew its prekeys |
| Contact request | that there is one | Yes |
| Call (VoIP) | **the caller's account id, the call id, voice or video, the time** | The system's call screen |

**The call push tells Apple too much.** It names the caller, because iOS
requires an application woken this way to show a call at once, before it
could ask anyone. Apple therefore sees which account calls which device. It
is an open issue, `PUSH-1` ([Chapter 7 §7.3](./07-implementation-status.md#73-open-security-issues)).
The display-name field is sent empty. A client MUST NOT trust the push: who is
calling is confirmed by the encrypted offer ([Chapter 10](./10-calls.md)).

The token Apple gives a device for receiving pushes is stored encrypted on the
server, which deletes a token only after every environment it may belong to
has refused it.

## 16.5 References

- Server: `construct-server/messaging-service/src/notification_core.rs`,
  `construct-server/crates/construct-apns/src/types.rs`.
- Apple: `construct-apple/ConstructNotifications/NotificationService.swift`,
  `construct-apple/ConstructNotifications/AlertDecision.swift`.
- Schema: `construct-protos/services/notification_service.proto`.
