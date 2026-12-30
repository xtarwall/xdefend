using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Threading.Tasks;
using Xunit;

namespace Xtarwall.XDefend.Tests;

// A report-only body view must never suppress a hard rule that matches a LATER view of the same body.
// Mirrors front/test/regressions.test.js "finding 2". On the pre-fix code matchBody returned on the first
// matching view even when it was the soft xss.stored-script content hit, so rule=xss.stored-script with no 403.
public class GuardMissesViewsTests
{
    const string Meta = "http://169.254.169.254/latest";

    static object Doc(string json) => Js.jsonParse(json);

    static XDefend BlockGuard() => XDefend.Create(new Options().Hints(false).Mode(Mode.Block));

    static Decision DecideViews(XDefend g, string ip, params object[] views)
    {
        var info = Info.Of("POST", "/x");
        info.Ip(ip);
        info.body = new XDefend.BodyViews(views, false);
        return g.Decide(info);
    }

    [Fact]
    public void SoftViewDoesNotSuppressLaterHard()
    {
        var g = BlockGuard();
        object soft = Doc("{\"body\":\"<script>x</script>\"}");
        object hard = Doc("{\"u\":\"" + Meta + "\"}");

        var d = DecideViews(g, "203.0.113.9", soft, hard);
        Assert.Equal("ssrf.metadata-host", d.Rule);
        Assert.Equal(403, d.Respond.Status);

        // reverse order: the hard view decides at once
        d = DecideViews(g, "203.0.113.10", hard, soft);
        Assert.Equal("ssrf.metadata-host", d.Rule);
        Assert.Equal(403, d.Respond.Status);
    }

    [Fact]
    public void SoftOnlyReportsNeverRefuses()
    {
        var g = BlockGuard();
        var d = DecideViews(g, "203.0.113.11", Doc("{\"body\":\"<script>x</script>\"}"), Doc("{\"body\":\"hello\"}"));
        Assert.Null(d.Respond); // a content field is never refused in block mode
        Assert.Equal("xss.stored-script", d.Rule);
    }

    // No shared state leaks across concurrent requests: a hard refusal (SSRF) and a content report
    // (body field) fired in parallel must each keep their own verdict.
    [Fact]
    public void ConcurrentNoStateLeak()
    {
        var g = XDefend.Create(new Options().Hints(false).Mode(Mode.Block).RateLimitOff());
        var leaks = new ConcurrentBag<string>();
        var tasks = new List<Task>();
        for (int i = 0; i < 40; i++)
        {
            int k = i;
            tasks.Add(Task.Run(() =>
            {
                var d = DecideViews(g, $"198.{k % 200 + 1}.100.1", Doc("{\"u\":\"http://169.254.169.254/latest/meta-data/\"}"));
                if (d.Respond == null || d.Respond.Status != 403 || d.Rule != "ssrf.metadata-host")
                    leaks.Add($"refusal leaked: rule={d.Rule} respond={d.Respond}");
            }));
            tasks.Add(Task.Run(() =>
            {
                var d = DecideViews(g, $"198.{k % 200 + 1}.100.2", Doc("{\"body\":\"<script>x</script>\"}"));
                if (d.Respond != null)
                    leaks.Add($"report leaked a refusal: rule={d.Rule}");
            }));
        }
        Task.WaitAll(tasks.ToArray());
        Assert.True(leaks.IsEmpty, leaks.IsEmpty ? "" : string.Join("; ", leaks));
    }
}
