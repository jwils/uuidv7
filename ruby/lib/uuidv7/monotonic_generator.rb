# frozen_string_literal: true

require 'securerandom'

module UUIDv7
  module MonotonicGenerator
    COUNTER_MAX = 0xFFF # 12 bits = 4095

    @mutex = Mutex.new
    @last_timestamp = 0
    @counter = 0

    class << self
      def generate(&clock)
        timestamp, counter_value = @mutex.synchronize do
          ts = clock ? clock.call : (Time.now.to_f * 1000).to_i
          cv = nil

          if ts == @last_timestamp
            @counter = (@counter + 1) & COUNTER_MAX

            if @counter.zero?
              loop do
                ts = clock ? clock.call : (Time.now.to_f * 1000).to_i
                break if ts != @last_timestamp

                sleep(0.0001) unless clock
              end
              @counter = SecureRandom.random_number(COUNTER_MAX + 1)
            end
            cv = @counter
          else
            @counter = SecureRandom.random_number(COUNTER_MAX + 1)
            cv = @counter
            @last_timestamp = ts
          end

          [ts, cv]
        end

        rand_b = SecureRandom.random_number(2**62)
        Generator.build(timestamp, counter_value, rand_b)
      end

      def generate_compact(&clock)
        Base62.encode(generate(&clock))
      end

      def reset_state!
        @mutex.synchronize do
          @last_timestamp = 0
          @counter = 0
        end
      end
    end
  end
end
