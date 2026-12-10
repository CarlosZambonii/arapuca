#include <arapuca/ssh/line_editor.hpp>

namespace arapuca::ssh {
namespace {

constexpr char kCtrlA = '\x01';
constexpr char kCtrlC = '\x03';
constexpr char kCtrlD = '\x04';
constexpr char kCtrlE = '\x05';
constexpr char kCtrlK = '\x0b';
constexpr char kCtrlU = '\x15';
constexpr char kCtrlW = '\x17';
constexpr char kBackspace = '\x08';
constexpr char kDelete = '\x7f';
constexpr char kEscape = '\x1b';
constexpr char kTab = '\t';

/// The echo that erases `count` characters to the left of the cursor, one
/// backspace-space-backspace each: what a terminal shows when they go.
std::string erase_left(std::size_t count) {
    std::string echo;
    for (std::size_t i = 0; i < count; ++i) {
        echo += "\b \b";
    }
    return echo;
}

}  // namespace

void LineEditor::reset() {
    buffer_.clear();
    cursor_ = 0;
    escape_ = 0;
    escape_params_.clear();
    history_index_.reset();
    saved_buffer_.clear();
}

void LineEditor::finish_recall() {
    history_index_.reset();
    saved_buffer_.clear();
}

void LineEditor::move_cursor(std::size_t to) {
    cursor_ = to;
    used_line_editing_ = true;
}

void LineEditor::erase_before_cursor(std::size_t count, std::string& echo) {
    if (count == 0) {
        return;
    }
    echo += erase_left(count);
    buffer_.erase(cursor_ - count, count);
    cursor_ -= count;
    used_line_editing_ = true;
}

void LineEditor::recall(bool older, std::string& echo) {
    if (history_ == nullptr || history_->empty()) {
        return;
    }
    if (!history_index_) {
        if (!older) {
            return;  // down with nothing recalled does nothing
        }
        saved_buffer_ = buffer_;
        history_index_ = history_->size() - 1;
    } else if (older) {
        if (*history_index_ == 0) {
            return;  // already at the oldest line
        }
        --*history_index_;
    } else if (*history_index_ + 1 < history_->size()) {
        ++*history_index_;
    } else {
        // Past the newest line: back to the line being edited.
        echo += erase_left(buffer_.size());
        buffer_ = saved_buffer_;
        cursor_ = buffer_.size();
        finish_recall();
        echo += buffer_;
        used_line_editing_ = true;
        return;
    }
    echo += erase_left(buffer_.size());
    buffer_ = (*history_)[*history_index_];
    cursor_ = buffer_.size();
    echo += buffer_;
    used_line_editing_ = true;
}

void LineEditor::handle_escape_final(char byte, std::string& echo) {
    switch (byte) {
        case 'A':  // up arrow
            recall(true, echo);
            return;
        case 'B':  // down arrow
            recall(false, echo);
            return;
        case 'C':  // right arrow
            if (cursor_ < buffer_.size()) {
                move_cursor(cursor_ + 1);
            }
            return;
        case 'D':  // left arrow
            if (cursor_ > 0) {
                move_cursor(cursor_ - 1);
            }
            return;
        case 'H':  // home
            move_cursor(0);
            return;
        case 'F':  // end
            move_cursor(buffer_.size());
            return;
        case '~':
            // Delete is ESC [ 3 ~: the character under the cursor goes.
            if (escape_params_ == "3" && cursor_ < buffer_.size()) {
                const std::string tail = buffer_.substr(cursor_ + 1);
                buffer_.erase(cursor_, 1);
                echo += tail + " ";
                echo.append(tail.size() + 1, '\b');
                used_line_editing_ = true;
            }
            return;
        default:
            return;
    }
}

EditorStep LineEditor::feed(char byte) {
    EditorStep step;

    // An arrow key arrives as ESC [ A, Home as ESC O H, Delete as ESC [ 3 ~
    // and Ctrl+Right as ESC [ 1 ; 5 C. A CSI sequence goes on through its
    // parameter and intermediate bytes (0x20 to 0x3F) to one final byte
    // (0x40 to 0x7E). The final byte is what the key was: arrows recall
    // history and move the cursor, Delete drops a character, and anything
    // else is swallowed, which keeps the tail out of the buffer and the
    // echo and tells us a person is editing. A sequence that never ends
    // is dropped after a few bytes, as a terminal would give up on it.
    constexpr std::uint8_t kCsi = 2;
    constexpr std::uint8_t kSs3 = 3;
    constexpr std::size_t kLongestCsi = 16;
    if (escape_ == 1) {
        if (byte == '[') {
            escape_ = kCsi;
        } else if (byte == 'O') {
            escape_ = kSs3;
        } else {
            escape_ = 0;
        }
        escape_params_.clear();
        return step;
    }
    if (escape_ == kSs3) {
        escape_ = 0;
        used_line_editing_ = true;
        handle_escape_final(byte, step.echo);
        return step;
    }
    if (escape_ == kCsi) {
        const auto code = static_cast<unsigned char>(byte);
        if (code >= 0x20 && code <= 0x3F && escape_params_.size() < kLongestCsi) {
            escape_params_.push_back(byte);
            return step;
        }
        escape_ = 0;
        used_line_editing_ = true;
        if (code >= 0x20 && code <= 0x7E) {
            handle_escape_final(byte, step.echo);
            return step;
        }
        // Not part of a sequence: a control byte such as Enter goes on below.
    }

    switch (byte) {
        case kEscape:
            escape_ = 1;
            return step;

        case '\r':
        case '\n':
            step.event = LineEvent::Line;
            step.line = buffer_;
            step.echo = "\r\n";
            buffer_.clear();
            cursor_ = 0;
            finish_recall();
            return step;

        case kCtrlC:
            step.event = LineEvent::Interrupt;
            step.echo = "^C\r\n";
            buffer_.clear();
            cursor_ = 0;
            finish_recall();
            return step;

        case kCtrlD:
            if (buffer_.empty()) {
                step.event = LineEvent::EndOfFile;
                return step;
            }
            if (cursor_ < buffer_.size()) {
                // Delete the character under the cursor; at the end of the
                // line there is nothing to delete, as in readline.
                const std::string tail = buffer_.substr(cursor_ + 1);
                buffer_.erase(cursor_, 1);
                step.echo = tail + " ";
                step.echo.append(tail.size() + 1, '\b');
                used_line_editing_ = true;
            }
            return step;

        case kCtrlA:
            move_cursor(0);
            return step;

        case kCtrlE:
            move_cursor(buffer_.size());
            return step;

        case kCtrlU:
            // Kill from the cursor back to the start of the line.
            erase_before_cursor(cursor_, step.echo);
            return step;

        case kCtrlK:
            // Kill from the cursor to the end of the line.
            if (cursor_ < buffer_.size()) {
                const std::size_t tail = buffer_.size() - cursor_;
                buffer_.erase(cursor_);
                step.echo.append(tail, ' ');
                step.echo.append(tail, '\b');
                used_line_editing_ = true;
            }
            return step;

        case kCtrlW: {
            // Kill the word before the cursor, with the blanks before it.
            std::size_t pos = cursor_;
            while (pos > 0 && buffer_[pos - 1] == ' ') {
                --pos;
            }
            while (pos > 0 && buffer_[pos - 1] != ' ') {
                --pos;
            }
            erase_before_cursor(cursor_ - pos, step.echo);
            return step;
        }

        case kBackspace:
        case kDelete:
            used_line_editing_ = true;
            if (cursor_ > 0) {
                // Move left, overwrite with a space, move left again. This is
                // what a real terminal does and what makes the editing look
                // right on the attacker's screen. The tail after the deleted
                // character is reprinted, then the cursor comes back over it.
                const std::string tail = buffer_.substr(cursor_);
                buffer_.erase(cursor_ - 1, 1);
                --cursor_;
                step.echo = "\b" + tail + " ";
                step.echo.append(tail.size() + 1, '\b');
            }
            return step;

        case kTab:
            used_tab_ = true;
            // Noticed, not acted on. Completing would mean exposing the fake
            // filesystem's shape through timing and output in a way that is
            // easy to get subtly wrong.
            return step;

        default:
            break;
    }

    // Other control characters are swallowed: echoing them would let an
    // attacker write escape sequences into the operator's terminal through
    // the transcript.
    if (static_cast<unsigned char>(byte) < 0x20) {
        return step;
    }

    if (buffer_.size() < kMaxLineLength) {
        // Insert at the cursor, not only at the end: the tail after it is
        // reprinted and the cursor comes back over it.
        const std::string tail = buffer_.substr(cursor_);
        buffer_.insert(cursor_, 1, byte);
        ++cursor_;
        step.echo.push_back(byte);
        step.echo += tail;
        step.echo.append(tail.size(), '\b');
    }
    return step;
}

std::vector<EditorStep> LineEditor::feed(std::string_view bytes) {
    std::vector<EditorStep> steps;
    std::string pending_echo;

    for (const char byte : bytes) {
        EditorStep step = feed(byte);
        pending_echo += step.echo;

        if (step.event != LineEvent::None) {
            step.echo = std::move(pending_echo);
            pending_echo.clear();
            steps.push_back(std::move(step));
        }
    }

    if (!pending_echo.empty()) {
        EditorStep tail;
        tail.echo = std::move(pending_echo);
        steps.push_back(std::move(tail));
    }
    return steps;
}

}  // namespace arapuca::ssh
