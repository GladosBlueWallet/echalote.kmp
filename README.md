# echalote.kmp

[![Live Tor](https://github.com/GladosBlueWallet/echalote.kmp/actions/workflows/live-tor.yml/badge.svg?branch=master)](https://github.com/GladosBlueWallet/echalote.kmp/actions/workflows/live-tor.yml)

Kotlin Multiplatform port of [`@hazae41/echalote`](https://github.com/Overtorment/echalote) (Overtorment fork): a Tor client that bootstraps over **meek** and builds a 3-hop **exit circuit**.

Primary targets are **Android** and **iOS**. JVM and linuxX64 are extra.

The consumer-facing API matches the TypeScript library: `Echalote.createExitDialer()` then `dial(host, port)` returning a byte duplex (`stream.outer`).

Do **not** use the retired Azure meek endpoint (`meek.azureedge.net`). The default is Tor Browser’s CDN77 backend.

## Usage

```kotlin
import io.bluewallet.echalote.Echalote
import io.bluewallet.echalote.ExitDialerOptions

val dialer = Echalote.createExitDialer(
    ExitDialerOptions(
        meekUrl = Echalote.DEFAULT_MEEK_URL, // https://1603026938.rsc.cdn77.org/
        extendTimeoutMs = 15_000,
        openTimeoutMs = 20_000,
        circuitAttempts = 3,
        circuitRace = 2,
    ),
)
val stream = dialer.dial("check.torproject.org", 443)
// stream.outer is a ByteDuplex of the RELAY_BEGIN stream
stream.close()
dialer.dispose()
```

Cold start (first GET/POST or `dial`) can take tens of seconds. Pass `onProgress` to show a percent and a stage:

```kotlin
val response = Echalote.fetch(
    url = "https://check.torproject.org/api/ip",
    method = "GET",
    onProgress = { percent, stage ->
        // percent is 0..100 and never goes backwards
        // stage is text such as "Downloading directory"
        // may run off the main thread; hop to UI if you update a view
    },
)
val stream = Echalote.dial(
    host = "seed.example",
    port = 8333,
    onProgress = { percent, stage -> },
)
```

Fetches normally share one Tor connection and circuit per host. Pass `isolation = "tag"` to `Echalote.fetch` to give a tag its own Tor connection, guard (in direct relay mode) and circuits, shared by nothing else and never resuming TLS sessions. A tag keeps its connection until you call `Echalote.closeIsolation("tag")` (close it only after fetches with that tag have settled: a fetch still in flight may be retried on a new connection, which recreates the tag); the next fetch with the tag starts on a new one.

Directory consensus/microdescriptors are fetched over **clearnet HTTP** (same as the original). The Tor link TLS to the guard runs in userspace over meek (`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`, no root CA check; the leaf certificate DER is used for CERTS `sign_to_tls`). HTTPS to destinations is TLS 1.2 with `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` or `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`; the chain is checked against the platform trust store, and ECDSA signatures are verified by the platform (JCA, Security.framework). linuxX64 has neither, so HTTPS fails closed there.

Optional **direct relay mode** (`Echalote.setDirectRelay(true)`) skips meek and connects over TCP straight to a guard relay's ORPort (Android, JVM and iOS; not linuxX64). It is much faster but shows the network that the device uses Tor; if the guard can't be reached it falls back to meek. Switching takes effect immediately: the current Tor connection and HTTPS sessions are dropped and in-flight requests are retried on the new route. The Live Tor workflow runs it for real on the JVM and in the iOS simulator.

## Coordinates

`io.bluewallet:echalote`

## Tests

```bash
./gradlew :echalote:jvmTest
```
