using AI.Sentinel;
using AI.Sentinel.Aot.Probe;
using AI.Sentinel.Detection;
using Microsoft.Extensions.DependencyInjection;

// Roots AddAISentinel and AddDetector<T> under Native AOT. DetectorRegistrationTrimTests publishes
// this project and reads the ILC warnings; run by hand, the binary prints "ok" and exits 0.
// It also signs and verifies a profile, which exercises Ed25519 under Native AOT, and authorizes a
// model-requested tool call, which exercises the generated policy names and the argument JSON.
var services = new ServiceCollection();
services.AddAISentinel(o => o.AddDetector<ProbeDetector>().AddDetector(_ => new ProbeDetector()));

using var provider = services.BuildServiceProvider();
_ = provider.GetRequiredService<IDetectionPipeline>();

if (!ProfileProbe.Run())
{
    Console.Error.WriteLine("profile signing failed");
    return 1;
}

if (!await AuthorizationProbe.RunAsync().ConfigureAwait(false))
{
    Console.Error.WriteLine("tool call authorization failed");
    return 1;
}

Console.WriteLine("ok");
return 0;
