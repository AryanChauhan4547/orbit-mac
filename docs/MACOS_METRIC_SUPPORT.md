# macOS GPU and network metric support

Source reviewed: Orbit `4aa82af0add11853e0c5caf4fc0421a25774398b`.
This is a source and Apple documentation review, not a Mac measurement or
proof that the current package is sandboxed. The decision below assumes a
non-root Orbit with no privileged helper, extra monitoring entitlement,
system extension, or packet capture.

## What the supported interfaces measure

| Scope | Supported evidence | Limit for Orbit |
| --- | --- | --- |
| GPU inventory | Orbit reads cached `SPDisplaysDataType` ([source](../src/sys_optimizer/hardware_env.py#L56-L100)); Metal can also [enumerate available GPU devices](https://developer.apple.com/documentation/metal/mtlcopyalldevices%28%29/). | Device/model, core count and capabilities are not utilization. Report only what the inventory returns. |
| GPU work issued by Orbit | For Orbit-owned Metal commands, use [GPU start/end time](https://developer.apple.com/documentation/metal/mtlcommandbuffer/gpustarttime) after completion, or sample only [counters and sampling points the device supports](https://developer.apple.com/documentation/metal/confirming-which-counters-and-counter-sets-a-gpu-supports). [MetricKit](https://developer.apple.com/documentation/metrickit) can report the instrumented app’s own GPU time in eligible daily reports ([macOS 26+ for the `MXMetricManager` daily reports](https://developer.apple.com/documentation/metrickit/mxmetricmanager)). | Requires Orbit to do/instrument supported work and a supported device/OS. These are timings or counter samples, not a general live GPU percentage. A command buffer’s pre-completion zero is not a measurement. |
| GPU activity system-wide or by other app | [Activity Monitor’s GPU History](https://support.apple.com/en-asia/guide/activity-monitor/actm9329b315/mac) is available to a person for comparison. No documented in-app source was identified for reliable live system-wide or cross-app utilization under the policy above. | Keep `gpu_utilisation` unavailable. Do not use Orbit’s timing, GPU inventory, or private driver values as a substitute. |
| Orbit’s own network traffic | [Network.framework per-connection reports](https://developer.apple.com/documentation/network/nwconnection/datatransferreport/pathreport) expose path application-byte counts. [URLSession transaction metrics](https://developer.apple.com/documentation/foundation/urlsessiontasktransactionmetrics/countofrequestbodybytessent) count the instrumented request/response bytes. | Only traffic measured by the relevant connections/tasks, not link traffic or every byte used by Orbit’s process tree. Ordinary [sandbox outgoing-client permission](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.network.client) still applies to opening connections. Do not generate traffic just to fill the card. |
| Network interface and visible sockets | Orbit collects [interface counters](../src/sys_optimizer/network.py#L25-L63) and [visible TCP/UDP socket snapshots](../src/sys_optimizer/network.py#L459-L549). [Apple’s netstat source](https://github.com/apple-oss-distributions/network_cmds/blob/main/netstat.tproj/main.c#L806-L900) shows cumulative per-socket bytes and the last socket PID, not a bundle-wide traffic meter. | If exposed, label these as interface totals/rates or partial visible-socket bytes, not complete per-app rates. Short-lived, closed, unattributed, or hidden sockets are not covered reliably by snapshots. Do not combine interfaces and sockets into the same total. |
| Complete live bandwidth by other app | Apple’s [Network Extension entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension) and [TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) describe an explicitly configured macOS content-filter system extension. [Flow source app ID](https://developer.apple.com/documentation/networkextension/nefilterflow/sourceappidentifier) and [flow byte reports](https://developer.apple.com/documentation/networkextension/nefilterreport/bytesinboundcount) apply to covered flows; the byte count is valid on flow-close reports. [Activation can require user approval](https://developer.apple.com/documentation/systemextensions/ossystemextensionrequestdelegate/requestneedsuserapproval%28_%3A%29). | Out of scope for the current no-extension policy. Entitlement alone is not universal live coverage. Keep `per_app_bandwidth` unavailable, even if visible socket or interface counters are present. |

## Unavailable gates

- The adaptive [health summary](../src/sys_optimizer/dashboard.py#L297-L361)
  already returns `value: null` with `kind: unavailable` for the two headline
  values. For future UI wording, specify scope: **system-wide GPU utilization
  unavailable** and **complete live per-app bandwidth unavailable**. Do not
  imply that Apple exposes no own-workload metrics.
- Use zero only for a valid measured zero. Missing permissions, absent
  counters, unrecognized formats, stale samples, and counter resets do not
  prove inactivity. A rate requires two valid samples from the same scope
  and a positive elapsed interval. Never trigger an optimizer action because
  one of these metrics is missing.
- Review gap: the [interface rate path](../src/sys_optimizer/network.py#L609-L674)
  can default missing byte counters to zero and clamp drops to zero. The
  [socket parser](../src/sys_optimizer/network.py#L459-L549) can return empty
  results when collection failed. A synthetic denial with a prior interface
  sample reproduced an available zero rate and empty socket results;
  neither fallback certifies a measured zero. This note does not
  change those paths.

## Safe synthetic acceptance

In one offline fixture, provide GPU/display inventory and valid aggregate
interface samples, but mark GPU counters unsupported and have the socket
provider deny access or return an unusable format. Assert both headline
metrics remain `null`/`unavailable` with reasons, the valid inventory and
aggregate stay visible at their own scope, and a failed socket sample is
not shown as zero traffic. Stub any command, socket or action entry point:
there must be no probe, permission prompt, extension activation, endpoint
collection or optimizer action. Use in-memory data only.

The existing [adaptive UI tests](../tests/test_adaptive_ui.py#L182-L197)
cover the missing headline fields; the combined fixture above is the
acceptance target, not proof of real hardware behavior.
