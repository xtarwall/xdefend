#nullable disable
using System;
using System.Collections.Generic;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>NeverHold: addresses and ranges that are never given the 429 hold (conformance/never-hold-cases.json).</summary>
public class NeverHoldTests
{
    static Js.JsObject Cases() => ConformanceTests.O(ConformanceTests.Load("conformance/never-hold-cases.json"));

    static Options Rate(Js.JsObject c)
    {
        var rl = ConformanceTests.O(c.get("rateLimit"));
        return new Options().Mode(Mode.Block).Hints(false)
            .RateLimit(rl.get("matches") as double?, rl.get("perSeconds") as double?, rl.get("holdSeconds") as double?);
    }

    [Fact]
    public void Sequences()
    {
        var c = Cases();
        foreach (object x in ConformanceTests.L(c.get("sequences")))
        {
            var s = ConformanceTests.O(x);
            double now = 0;
            XDefend g = XDefend.Create(Rate(c).NeverHold(s.get("neverHold")).Now(() => now));
            var steps = ConformanceTests.L(s.get("steps"));
            for (int i = 0; i < steps.Count; i++)
            {
                var st = ConformanceTests.O(steps[i]);
                now = (double)st.get("at");
                Decision d = g.Decide(ConformanceTests.MakeInfo(ConformanceTests.O(st.get("request"))));
                Assert.True(ConformanceTests.Same(d, ConformanceTests.O(st.get("expect"))),
                    s.get("id") + " step " + i + ": got " + Show(d) + " want " + Js.jsonStringify(st.get("expect")));
                object srcWant = ConformanceTests.O(st.get("expect")).get("sources");
                if (srcWant != null)
                {
                    var want = ConformanceTests.O(srcWant);
                    var src = g.Sources;
                    Assert.Equal((double)want.get("counting"), src["counting"]);
                    Assert.Equal((double)want.get("held"), src["held"]);
                }
            }
        }
    }

    [Fact]
    public void Reports()
    {
        var c = Cases();
        foreach (object x in ConformanceTests.L(c.get("reports")))
        {
            var r = ConformanceTests.O(x);
            var events = new List<Event>();
            XDefend g = XDefend.Create(Rate(c).NeverHold(r.get("neverHold")).OnEvent(events.Add));
            Decision d = g.Decide(ConformanceTests.MakeInfo(ConformanceTests.O(r.get("request"))));
            Assert.True(d.Respond != null && d.Respond.Status == 403, (string)r.get("id"));
            Event ev = null;
            foreach (Event e in events) if (e.Type == "rule_match") { ev = e; break; }
            Assert.True(ev != null, r.get("id") + ": the match is still reported");
            var want = ConformanceTests.O(r.get("expect"));
            Assert.Equal(want.get("ruleId"), ev.RuleId);
            Assert.Equal(true.Equals(want.get("neverHold")), ev.NeverHold);
        }
    }

    [Fact]
    public void WrongEntryStopsAtStart()
    {
        var c = Cases();
        foreach (object x in ConformanceTests.L(c.get("refused")))
        {
            object raw = ConformanceTests.O(x).get("neverHold");
            var err = Assert.Throws<ArgumentException>(() => XDefend.Create(new Options().NeverHold(raw)));
            Assert.Contains("NeverHold", err.Message, StringComparison.Ordinal);
        }
        XDefend.Create(new Options().NeverHold(Array.Empty<string>()));
        XDefend.Create(new Options());
    }

    [Fact]
    public void AtMost256Entries()
    {
        var many = new List<string>();
        for (int i = 0; i < 256; i++) many.Add("192.0.2." + (i % 256));
        XDefend.Create(new Options().NeverHold(many));
        many.Add("192.0.3.1");
        var err = Assert.Throws<ArgumentException>(() => XDefend.Create(new Options().NeverHold(many)));
        Assert.Contains("at most 256", err.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AddressIsTheOneTheHoldAlreadyUsesWithProxyHops()
    {
        var c = Cases();
        XDefend g = XDefend.Create(Rate(c).ProxyHops(1).NeverHold(new[] { "203.0.113.10" }));
        int Run(string url, string xff)
        {
            string ip = g.ipFrom("10.0.0.1", xff);
            Decision d = g.Decide(Info.Of("GET", url).Ip(ip));
            return d.Respond == null ? 200 : d.Respond.Status;
        }
        for (int i = 0; i < 3; i++) Assert.Equal(403, Run("/.env", "198.51.100.1, 203.0.113.10"));
        Assert.Equal(200, Run("/", "198.51.100.1, 203.0.113.10"));
        g = XDefend.Create(Rate(c).ProxyHops(1).NeverHold(new[] { "203.0.113.10" }));
        string spoof = "203.0.113.10, 198.51.100.9";
        Assert.Equal(403, Run("/.env", spoof));
        Assert.Equal(403, Run("/.env", spoof));
        Assert.Equal(429, Run("/", spoof));
    }

    [Fact]
    public void OnlyArraysAndListsAreAccepted()
    {
        XDefend.Create(new Options().NeverHold(new[] { "203.0.113.10" }));
        XDefend.Create(new Options().NeverHold(new List<string> { "203.0.113.10" }));
        var dict = Assert.Throws<ArgumentException>(() => XDefend.Create(new Options().NeverHold(new Dictionary<string, string> { ["a"] = "203.0.113.10" })));
        Assert.Contains("array", dict.Message, StringComparison.OrdinalIgnoreCase);
        var set = Assert.Throws<ArgumentException>(() => XDefend.Create(new Options().NeverHold(new HashSet<string> { "203.0.113.10" })));
        Assert.Contains("array", set.Message, StringComparison.OrdinalIgnoreCase);
        var boom = Assert.Throws<ArgumentException>(() => XDefend.Create(new Options().NeverHold(new BoomEnum())));
        Assert.Contains("array", boom.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LimitIsCheckedBeforeCopying()
    {
        var many = new List<string>();
        for (int i = 0; i < 257; i++) many.Add("192.0.2." + (i % 256));
        var err = Assert.Throws<ArgumentException>(() => XDefend.Create(new Options().NeverHold(many)));
        Assert.Contains("at most 256", err.Message, StringComparison.Ordinal);
        var over = Assert.Throws<ArgumentException>(() => XDefend.Create(new Options().NeverHold(new OverLimitEnum())));
        Assert.Contains("array", over.Message, StringComparison.OrdinalIgnoreCase);
    }

    sealed class BoomEnum : System.Collections.IEnumerable
    {
        public System.Collections.IEnumerator GetEnumerator() { throw new InvalidOperationException("NeverHold copied an enumerable"); }
    }

    sealed class OverLimitEnum : System.Collections.IEnumerable
    {
        public System.Collections.IEnumerator GetEnumerator()
        {
            for (int i = 0; i < 1000; i++) yield return "192.0.2.1";
        }
    }

    static string Show(Decision d)
    {
        if (d.Respond == null) return "pass rule=" + d.Rule;
        return d.Respond.Status + " " + d.Respond.Text + " rule=" + d.Rule;
    }
}
