#nullable disable
using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading.Tasks;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>OnInternalError: what happens to a request the guard ITSELF fails on (conformance/internal-error-cases.json).</summary>
public class InternalErrorTests
{
    static XDefend Failing(string fault, Options o)
    {
        if (fault == "rule")
        {
            XDefend g = XDefend.Create(o.Hints(false));
            g.rules.Clear();
            g.rules.Add(new Rules.Rule("test.throws", "x", "x", _ => throw new InvalidOperationException("secret detail"), null));
            return g;
        }
        DecoyGuard d = DecoyGuard.Builder().Route("r1", "/old-admin").Build();
        typeof(DecoyGuard).GetField("routes", BindingFlags.Instance | BindingFlags.NonPublic).SetValue(d, null); // the decoy check throws
        return XDefend.Create(o.Hints(false).Decoys(d));
    }

    [Fact]
    public void SharedCases()
    {
        var doc = ConformanceTests.O(ConformanceTests.Load("conformance/internal-error-cases.json"));
        var defaults = ConformanceTests.O(ConformanceTests.O(doc.get("defaults")).get("dotnet"));
        int n = 0;
        foreach (string fault in new[] { "rule", "decoys" })
            foreach (object x in ConformanceTests.L(doc.get("cases")))
            {
                var c = ConformanceTests.O(x);
                var want = ConformanceTests.O(c.get("expect"));
                string id = fault + " " + c.get("id");
                int told = 0;
                var o = new Options().Mode((string)c.get("mode") == "block" ? Mode.Block : Mode.Observe).OnError(_ => told++);
                if (c.get("option") is string s) o.OnInternalError(s == "refuse" ? InternalError.Refuse : InternalError.Allow);
                else if (want.keys.Contains("allow")) want = ConformanceTests.O(want.get((string)defaults.get(fault)));
                Decision d = Failing(fault, o).Decide(Info.Of("GET", "/hello").Ip("203.0.113.7"));
                bool refused = want.get("respond") is not null && want.get("respond") != Js.NULL;
                Assert.True(refused == (d.Respond != null), id);
                if (refused) Assert.True(d.Respond.Status == 403 && d.Respond.Text == "Forbidden", id);
                if (want.keys.Contains("rule")) Assert.True((want.get("rule") as string) == d.Rule, id);
                Assert.True(told == 1, id);
                n++;
            }
        Assert.Equal(12, n);
    }

    [Fact]
    public void BodiesTheRulesMustRead()
    {
        var bodies = ConformanceTests.L(ConformanceTests.O(ConformanceTests.Load("conformance/internal-error-cases.json")).get("bodies"));
        Assert.True(bodies.Count >= 10);
        foreach (object x in bodies)
        {
            string name = (string)ConformanceTests.O(x).get("name");
            string body = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String((string)ConformanceTests.O(x).get("body64")));
            int told = 0;
            XDefend g = XDefend.Create(new Options().Mode(Mode.Block).Hints(false).OnInternalError(InternalError.Allow).OnError(_ => told++));
            Decision d = g.Decide(Info.Of("POST", "/order").Header("content-type", "application/json").Body(body));
            Assert.True(d.Respond != null && d.Respond.Status == 403, name);
            Assert.True(told == 0, name);
        }
    }

    [Fact]
    public void UnknownValueStopsAtStart() =>
        Assert.Contains("OnInternalError must be", Assert.Throws<ArgumentException>(() => new Options().OnInternalError((InternalError)7)).Message, StringComparison.Ordinal);

    [Fact]
    public void DisabledRuleStillPassesByDefaultAndRefuseWins()
    {
        Decision D(Action<Options> f)
        {
            var o = new Options().Mode(Mode.Block).Disable("body.uninspectable");
            f(o);
            return Failing("rule", o).Decide(Info.Of("GET", "/hello"));
        }
        Assert.Null(D(_ => { }).Respond);
        Assert.Equal(403, D(o => o.OnInternalError(InternalError.Refuse)).Respond.Status);
    }
}
