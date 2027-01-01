# frozen_string_literal: true

# on_internal_error: what happens to a request the guard ITSELF fails on (conformance/internal-error-cases.json).
require_relative "helper"

class TestInternalError < Minitest::Test
  C = load_json(File.join(REPO, "conformance", "internal-error-cases.json"))

  def failing(fault, error = RuntimeError.new("secret detail"), **o)
    if fault == "rule"
      o[:rules] = [XDefend::Rules::Rule.new("test.throws", "x", "x", ->(_c) { raise error }, nil)]
    else
      o[:decoys] = Object.new.tap { |d| d.define_singleton_method(:inspect_request) { |_i| raise error } }
    end
    XDefend.create(hints: false, **o)
  end

  def test_cases
    %w[rule decoys].product(C["cases"]).each do |fault, c|
      errors = []
      o = c["option"].nil? ? {} : { on_internal_error: c["option"] }
      d = failing(fault, mode: c["mode"], on_error: ->(e) { errors << e }, **o).decide(C["request"])
      w = c["expect"]
      w = w[C["defaults"]["ruby"][fault]] if w.key?("allow")
      w["respond"].nil? ? assert_nil(d["respond"], "#{fault} #{c['id']}") : assert_equal(w["respond"], d["respond"], "#{fault} #{c['id']}")
      assert_equal [w["rule"]], [d["rule"]], "#{fault} #{c['id']}" if w.key?("rule")
      assert_equal 1, errors.size
    end
  end

  # the exception Ruby always had: a regex that ran past its timeout is refused when nothing is set
  def test_regex_timeout
    { nil => 403, "allow" => nil, "refuse" => 403 }.each do |option, status|
      %w[rule decoys].each do |fault|
        d = failing(fault, XDefend::Rules::TIMEOUT_ERROR.new("t"), mode: "block", on_internal_error: option).decide(C["request"])
        assert_equal [status], [d["respond"] && d["respond"]["status"]], "#{fault} #{option.inspect}"
      end
    end
    off = failing("rule", XDefend::Rules::TIMEOUT_ERROR.new("t"), mode: "block", disable: ["body.uninspectable"]).decide(C["request"])
    assert_nil off["respond"], "the disabled rule still turns the default refusal off"
  end

  def test_bodies_the_rules_must_read
    C["bodies"].each do |b|
      errors = []
      g = XDefend.create(mode: "block", hints: false, on_internal_error: "allow", on_error: ->(e) { errors << e })
      d = g.decide({ "method" => "POST", "url" => "/order", "headers" => { "content-type" => "application/json" }, "body" => b["body64"].unpack1("m").force_encoding("UTF-8") })
      assert_equal 403, d["respond"] && d["respond"]["status"], b["name"]
      assert_empty errors, b["name"]
    end
  end

  def test_unread_request
    require "xdefend/rack"
    C["unreadRequest"]["expect"].each do |option, status|
      g = XDefend.create(mode: "block", hints: false, inspect_body: false, on_internal_error: option)
      env = Hash.new { |_h, k| raise "secret detail" unless k == XDefend::Rack::SPOOLS } # reading the request raises
      assert_equal status || 200, XDefend::Rack.new(->(_e) { [200, {}, ["app"]] }, g).call(env)[0], option.inspect
    end
  end

  def test_unknown_value_stops_at_start
    (C["unknown"] + [true, 1]).each do |v|
      e = assert_raises(ArgumentError) { XDefend.create(on_internal_error: v) }
      assert_includes e.message, 'on_internal_error must be "allow" or "refuse"'
    end
    XDefend.create(on_internal_error: :refuse, hints: false)
  end
end
