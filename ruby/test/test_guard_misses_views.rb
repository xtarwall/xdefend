# frozen_string_literal: true

require_relative "helper"

# A report-only body view must never suppress a hard rule that matches a LATER view (or alt_url) of the same body.
class GuardMissesViewsTest < Minitest::Test
  META = "http://169.254.169.254/latest/meta-data/"

  def guard
    XDefend::Guard.new(mode: "block", inspect_body: true, hints: false)
  end

  def decide(views, ip: "203.0.113.9")
    guard.decide({ "method" => "POST", "url" => "/x", "headers" => {}, "ip" => ip, "views" => views })
  end

  def test_soft_view_does_not_suppress_later_hard
    soft = { "body" => "<script>x</script>" }
    hard = { "u" => META }
    d = decide([soft, hard])
    assert_equal "ssrf.metadata-host", d["rule"], "the later view's SSRF refusal must win over the first view's content report"
    assert_equal 403, d["respond"] && d["respond"]["status"]

    # reverse order: the hard view decides at once
    d = decide([hard, soft], ip: "203.0.113.10")
    assert_equal "ssrf.metadata-host", d["rule"]
    assert_equal 403, d["respond"]["status"]
  end

  def test_soft_only_still_reports_never_refuses
    d = decide([{ "body" => "<script>x</script>" }, { "body" => "hello" }], ip: "203.0.113.11")
    assert_nil d["respond"], "a report-only match is never refused in block mode"
    assert_equal "xss.stored-script", d["rule"]
  end

  # A soft content report in an alt_url reading must not stop the alt_urls scan from reaching a hard rule.
  def test_soft_view_does_not_suppress_hard_alt_url
    g = guard
    d = g.decide({ "method" => "POST", "url" => "/x", "headers" => {}, "ip" => "203.0.113.12",
                   "views" => [{ "body" => "<script>x</script>" }],
                   "alt_urls" => ["/x?url=http%3A%2F%2F169.254.169.254%2Flatest%2F"] })
    assert_equal "ssrf.metadata-host", d["rule"], "the alt_url's SSRF refusal must win over the view's content report"
    assert_equal 403, d["respond"]["status"]
  end

  # No shared state leaks across concurrent requests: a hard refusal and a report-only match fired
  # on one shared guard from many threads each keep their own verdict.
  def test_concurrent_no_state_leak
    g = guard
    leaks = Queue.new
    threads = []
    40.times do |i|
      threads << Thread.new do
        d = g.decide({ "method" => "POST", "url" => "/x", "headers" => {}, "ip" => "198.#{i % 200 + 1}.100.1",
                       "views" => [{ "u" => "http://169.254.169.254/latest/meta-data/" }] })
        leaks << "refusal leaked: #{d['rule']}" unless d["respond"] && d["respond"]["status"] == 403 && d["rule"] == "ssrf.metadata-host"
      end
      threads << Thread.new do
        d = g.decide({ "method" => "POST", "url" => "/x", "headers" => {}, "ip" => "198.#{i % 200 + 1}.100.2",
                       "views" => [{ "body" => "<script>x</script>" }] })
        leaks << "report leaked a refusal: #{d['rule']}" unless d["respond"].nil?
      end
    end
    threads.each(&:join)
    assert leaks.empty?, (leaks.empty? ? "" : leaks.pop)
  end

  # an own rule given through `rules:` without a callable `soft` is a hard rule: it refuses
  def test_customer_rule_without_soft_fails_closed
    nosoft = Struct.new(:id, :family, :title, :test).new("test.nosoft", "test", "always matches", ->(_c) { true })
    refute nosoft.respond_to?(:soft), "test premise: the rule has no soft method"
    g = XDefend::Guard.new(mode: "block", hints: false, rules: [nosoft])
    d = g.decide({ "method" => "GET", "url" => "/anything", "headers" => {}, "ip" => "203.0.113.9" })
    assert d["respond"] && d["respond"]["status"] == 403, "a rule with no soft must refuse (fail closed), got #{d['respond'].inspect}"
    assert_equal "test.nosoft", d["rule"]
  end

  def test_own_rule_with_a_soft_that_is_not_callable_is_a_hard_rule
    [true, 1, "yes", nil].each do |soft|
      rule = Struct.new(:id, :family, :title, :test, :soft).new("own.rule", "test", "always matches", ->(_c) { true }, soft)
      [{}, { "views" => [{ "a" => 1 }, { "b" => 2 }] }].each do |extra|
        g = XDefend::Guard.new(mode: "block", hints: false, rules: [rule])
        d = g.decide({ "method" => "GET", "url" => "/x", "headers" => {}, "ip" => "203.0.113.9" }.merge(extra))
        assert_equal [403, "own.rule"], [d.dig("respond", "status"), d["rule"]], soft.inspect
      end
    end
  end

  # strict uploads: an unread upload is reported as in the last release, also when a report-only rule matches
  def test_unscanned_upload_is_the_only_report
    { "block" => "blocked", "observe" => "observed" }.each do |mode, action|
      got = []
      g = XDefend::Guard.new(mode: mode, strict_uploads: true, hints: false, on_event: ->(e) { got << [e["ruleId"], e["action"]] })
      d = g.decide({ "method" => "POST", "url" => "/up?tip=-5", "headers" => {}, "ip" => "203.0.113.9", "unread" => "unscanned" })
      assert_equal "body.unscanned", d["rule"]
      assert_equal [["body.unscanned", action]], got
    end
  end

  # a symbol whose bytes are not UTF-8 is read like a string, never an error
  def test_stored_script_walk_reads_symbols_of_any_encoding
    assert_equal false, XDefend::Rules.stored_script_walk({ "a" => "\xFF".b.to_sym })
    assert_equal true, XDefend::Rules.stored_script_walk({ "a" => "\xFF<script>".b.to_sym })
  end
end
