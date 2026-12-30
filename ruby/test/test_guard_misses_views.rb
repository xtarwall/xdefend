# frozen_string_literal: true

require_relative "helper"

# A report-only body view must never suppress a hard rule that matches a LATER view (or alt_url) of the same body.
# Mirrors front/test/regressions.test.js "finding 2". On the pre-fix code match_info returned on the first matching
# view even when it was the soft xss.stored-script content hit, so rule=xss.stored-script with no 403.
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
    assert_nil d["respond"], "a content field is never refused in block mode"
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

  # No shared state leaks across concurrent requests: a never-markup refusal (name) and a content report (body)
  # fired on one shared guard from many threads must each keep their own verdict. The fix keeps the match context
  # in locals (match_info / decide), so there is no per-request state on the shared guard.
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

  # F3: a customer rule object given through `rules:` that does NOT define `soft` must be treated as a HARD rule (refuse,
  # fail CLOSED) when it matches, never raise a NoMethodError that fails the decision OPEN.
  def test_customer_rule_without_soft_fails_closed
    nosoft = Struct.new(:id, :family, :title, :test).new("test.nosoft", "test", "always matches", ->(_c) { true })
    refute nosoft.respond_to?(:soft), "test premise: the rule has no soft method"
    g = XDefend::Guard.new(mode: "block", hints: false, rules: [nosoft])
    d = g.decide({ "method" => "GET", "url" => "/anything", "headers" => {}, "ip" => "203.0.113.9" })
    assert d["respond"] && d["respond"]["status"] == 403, "a rule with no soft must refuse (fail closed), got #{d['respond'].inspect}"
    assert_equal "test.nosoft", d["rule"]
  end
end
