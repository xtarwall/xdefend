# frozen_string_literal: true

# never_hold: addresses and ranges that are never given the 429 hold (conformance/never-hold-cases.json).
require_relative "helper"

class TestNeverHold < Minitest::Test
  C = load_json(File.join(REPO, "conformance", "never-hold-cases.json"))

  def test_sequences
    C["sequences"].each do |s|
      t = 0
      opts = { mode: "block", hints: false, rate_limit: C["rateLimit"], never_hold: s["neverHold"], now: -> { t } }
      opts[:max_sources] = s["maxSources"] if s["maxSources"]
      g = XDefend.create(**opts)
      s["steps"].each_with_index do |st, i|
        t = st["at"]
        d = g.decide(st["request"])
        if st["expect"]["respond"].nil?
          assert_nil d["respond"], "#{s['id']} step #{i} respond"
        else
          assert_equal st["expect"]["respond"], d["respond"], "#{s['id']} step #{i} respond"
        end
        if st["expect"]["rule"].nil?
          assert_nil d["rule"], "#{s['id']} step #{i} rule"
        else
          assert_equal st["expect"]["rule"], d["rule"], "#{s['id']} step #{i} rule"
        end
        want = st["expect"]["sources"]
        if want
          src = g.sources
          assert_equal want["counting"], src["counting"], "#{s['id']} step #{i} counting"
          assert_equal want["held"], src["held"], "#{s['id']} step #{i} held"
        end
        if st["expect"].key?("isHeld")
          assert_equal st["expect"]["isHeld"], g.held?(st["request"]["ip"]), "#{s['id']} step #{i} isHeld"
        end
      end
    end
  end

  def test_reports
    C["reports"].each do |r|
      events = []
      g = XDefend.create(mode: "block", hints: false, rate_limit: C["rateLimit"], never_hold: r["neverHold"], on_event: ->(e) { events << e })
      d = g.decide(r["request"])
      assert_equal 403, d["respond"] && d["respond"]["status"], r["id"]
      ev = events.find { |e| e["type"] == "rule_match" }
      refute_nil ev, "#{r['id']}: the match is still reported"
      assert_equal r["expect"]["ruleId"], ev["ruleId"], r["id"]
      assert_equal r["expect"]["neverHold"], !!ev["neverHold"], r["id"]
    end
  end

  def test_wrong_entry_stops_at_start
    C["refused"].each do |c|
      err = assert_raises(ArgumentError) { XDefend.create(never_hold: c["neverHold"]) }
      assert_match(/never_hold/, err.message, c["neverHold"].inspect)
    end
    XDefend.create(never_hold: [])
    XDefend.create
  end

  def test_at_most_256_entries
    many = Array.new(256) { |i| "192.0.2.#{i % 256}" }
    XDefend.create(never_hold: many)
    err = assert_raises(ArgumentError) { XDefend.create(never_hold: many + ["192.0.3.1"]) }
    assert_match(/at most 256/, err.message)
  end

  def test_address_is_the_one_the_hold_already_uses_with_proxy_hops
    run = lambda do |g, url, xff|
      ip = g.ip_from("10.0.0.1", xff)
      d = g.decide({ "method" => "GET", "url" => url, "headers" => {}, "ip" => ip })
      d["respond"] ? d["respond"]["status"] : 200
    end
    g = XDefend.create(mode: "block", hints: false, proxy_hops: 1, rate_limit: C["rateLimit"], never_hold: ["203.0.113.10"])
    3.times { |i| assert_equal 403, run.call(g, "/.env", "198.51.100.1, 203.0.113.10"), "listed match #{i}" }
    assert_equal 200, run.call(g, "/", "198.51.100.1, 203.0.113.10")
    other = XDefend.create(mode: "block", hints: false, proxy_hops: 1, rate_limit: C["rateLimit"], never_hold: ["203.0.113.10"])
    spoof = "203.0.113.10, 198.51.100.9"
    assert_equal 403, run.call(other, "/.env", spoof)
    assert_equal 403, run.call(other, "/.env", spoof)
    assert_equal 429, run.call(other, "/", spoof)
  end

  def test_both_never_hold_names_are_refused_at_start
    err = assert_raises(ArgumentError) { XDefend.create(never_hold: ["203.0.113.10"], neverHold: ["203.0.113.10"]) }
    assert_match(/never_hold/, err.message)
    assert_match(/neverHold/, err.message)
    # with text keys too: the last one would have won in silence and the list would be gone
    [{ "never_hold" => ["203.0.113.10"], "neverHold" => [] }, { "never_hold" => ["203.0.113.10"], never_hold: [] }, { neverHold: [], "never_hold" => ["203.0.113.10"] }].each do |twice|
      assert_raises(ArgumentError) { XDefend.create(**twice) }
    end
  end
end
