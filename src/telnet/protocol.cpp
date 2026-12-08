#include <arapuca/core/limits.hpp>
#include <arapuca/telnet/protocol.hpp>

#include <array>

namespace arapuca::telnet {

std::string Decoder::greeting() {
    const std::array<unsigned char, 12> bytes = {
        kIac, kDo, kOptEcho, kIac, kDo, kOptNaws, kIac, kWill, kOptEcho, kIac, kWill, kOptSga};
    std::string out;
    for (const unsigned char byte : bytes) {
        out.push_back(static_cast<char>(byte));
    }
    return out;
}

Decoder::Output Decoder::feed(std::string_view bytes) {
    Output out;
    out.clean.reserve(bytes.size());

    for (const char raw : bytes) {
        const auto byte = static_cast<unsigned char>(raw);

        switch (state_) {
            case State::Data:
                if (byte == kIac) {
                    state_ = State::Iac;
                } else {
                    out.clean.push_back(raw);
                }
                break;

            case State::Iac:
                if (byte == kIac) {
                    // IAC IAC is a literal 0xFF in the data stream.
                    out.clean.push_back(static_cast<char>(kIac));
                    state_ = State::Data;
                } else if (byte == kWill || byte == kWont || byte == kDo || byte == kDont) {
                    command_ = byte;
                    state_ = State::Option;
                } else if (byte == kSb) {
                    subneg_.clear();
                    state_ = State::Subneg;
                } else {
                    // A two byte command with no option: NOP, GA, and the rest.
                    // Nothing to answer and nothing to record.
                    state_ = State::Data;
                }
                break;

            case State::Option: {
                // The three options the greeting raised: any answer about them
                // is taken as it comes and not answered again, which is what
                // keeps two telnets from negotiating in a loop.
                if (byte == kOptEcho || byte == kOptSga || byte == kOptNaws) {
                    if (byte == kOptEcho && (command_ == kDo || command_ == kDont)) {
                        echo_ = command_ == kDo;
                    }
                    state_ = State::Data;
                    break;
                }
                // Refuse every option, which keeps the peer in the default line
                // mode where it buffers a line and sends it on the newline. A
                // request that we do something is answered WONT, a claim that
                // the peer will do something is answered DONT.
                if (negotiations_ < limits::kMaxTelnetNegotiations) {
                    const unsigned char reply =
                        (command_ == kDo || command_ == kDont) ? kWont : kDont;
                    out.response.push_back(static_cast<char>(kIac));
                    out.response.push_back(static_cast<char>(reply));
                    out.response.push_back(raw);
                    ++negotiations_;
                }
                state_ = State::Data;
                break;
            }

            case State::Subneg:
                // Swallow subnegotiation payload until its terminating IAC SE,
                // keeping the first bytes: NAWS is the option, then the width
                // and height as two big endian 16 bit numbers.
                if (byte == kIac) {
                    state_ = State::SubnegIac;
                } else if (subneg_.size() < 8) {
                    subneg_.push_back(raw);
                }
                break;

            case State::SubnegIac:
                if (byte == kSe) {
                    if (subneg_.size() >= 5 && static_cast<unsigned char>(subneg_[0]) == kOptNaws) {
                        const unsigned width =
                            (static_cast<unsigned>(static_cast<unsigned char>(subneg_[1])) << 8U) |
                            static_cast<unsigned char>(subneg_[2]);
                        if (width >= 10 && width <= 1000) {
                            columns_ = width;
                        }
                    }
                    state_ = State::Data;
                } else {
                    // An escaped IAC inside the subnegotiation, or anything
                    // unexpected: keep swallowing until a real SE arrives.
                    if (byte == kIac && subneg_.size() < 8) {
                        subneg_.push_back(raw);
                    }
                    state_ = State::Subneg;
                }
                break;
        }
    }

    return out;
}

}  // namespace arapuca::telnet
