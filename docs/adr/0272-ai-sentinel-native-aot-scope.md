# ADR-272: AI.Sentinel's Native AOT scope and remaining exceptions

## Status

accepted (2026-12-15)

## Context

Product-line ADR-222 asks libraries to set `IsAotCompatible` and applications and CLIs to ship as Native AOT, or to say in a product ADR why not yet. A conformance check on 2026-12-13 ([#809](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/809)) found that only the `AI.Sentinel` core package set `IsAotCompatible`. The other 11 packable libraries did not, and the `sentinel` CLI, which hosts the dashboard, was described as "a managed tool" without a reason. The three hook CLIs (`sentinel-hook`, `sentinel-copilot-hook`, `sentinel-mcp`) already publish as Native AOT.

A build of each library with `IsAotCompatible` on 2026-12-15 gave this result:

* Nine build clean: Approvals.EntraPim, Approvals.Sqlite, ClaudeCode, Copilot, Detectors.Sdk, Mcp, OpenTelemetry, Policy.Rego and Sqlite.
* AspNetCore had two kinds of warnings. Its routes were mapped with `Delegate` handlers, which ASP.NET Core binds by reflection at run time, and the TRS stream serialized an anonymous type with reflection-based JSON.
* AzureSentinel calls `LogsIngestionClient.UploadAsync<T>` from Azure.Monitor.Ingestion. That method serializes the entries by reflection and carries `RequiresUnreferencedCode` and `RequiresDynamicCode`, whichever serializer is passed in.
* The `sentinel` CLI, built with the AOT analyzers, has reflection-based JSON in `ConversationLoader` and `JsonFormatter` and maps dashboard routes with `Delegate` handlers in `DashboardCommand`.

## Decision

* The nine clean libraries set `IsAotCompatible`, so the trim and AOT analyzers run on them with warnings as errors.
* AspNetCore sets `IsAotCompatible` and `EnableRequestDelegateGenerator`. The request delegate generator binds the endpoint handlers at compile time. The dashboard route table holds `RequestDelegate` handlers, and the approval-server table maps each route with its own method group. The TRS event is written without a serializer: it holds one integer and one enum name.
* AzureSentinel does not set `IsAotCompatible` yet. The columns of a user's data collection rule are the property names the current upload writes, so a replacement has to write the same JSON. It means uploading `RequestContent` serialized through a source-generated `JsonSerializerContext`, and doing the batching and gzip that `UploadAsync<T>` does today. That work is tracked in [#816](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/816).
* The `sentinel` CLI stays a framework-dependent `dotnet tool` on net10.0 and net11.0, as product-line ADR-251 (amended in product-line#22) allows for such tools. This is an exception to ADR-222's Native AOT rule for CLIs. It replays conversations, serves the dashboard and builds reports on a developer machine; it does not run on every tool call as the hooks do, so start-up time matters less, and the README installs it with `dotnet tool install`.
* Native AOT stays the goal for the CLI. It needs source-generated JSON in `ConversationLoader` and `JsonFormatter`, the request delegate generator for `DashboardCommand`, and a native distribution like the hooks have, through `eng/NativeTool.props` and the pointer packages.

## Consequences

* A new library must build with `IsAotCompatible`, unless this ADR is amended to list it.
* A new dashboard or approval-server route has to be mapped so the request delegate generator can bind it: a method group or lambda, not a `Delegate` from a table. The build fails otherwise.
* AzureSentinel stays outside the AOT guarantee until its upload path is rewritten. Hosts that publish as Native AOT should not reference it until then.
* The CLI keeps needing a .NET runtime with ASP.NET Core on the machine, which the .NET SDK includes.
