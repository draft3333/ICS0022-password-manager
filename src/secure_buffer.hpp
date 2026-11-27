#pragma once

#include <sodium.h>

#include <cstddef>
#include <new>
#include <stdexcept>
#include <utility>

namespace spm {

class SecureBuffer {
public:
    SecureBuffer() = default;

    explicit SecureBuffer(std::size_t capacity)
        : capacity_(capacity) {
        if (capacity_ == 0) {
            return;
        }
        data_ = static_cast<unsigned char*>(sodium_malloc(capacity_));
        if (data_ == nullptr) {
            throw std::bad_alloc();
        }
        if (sodium_mlock(data_, capacity_) != 0) {
            sodium_free(data_);
            data_ = nullptr;
            throw std::runtime_error("Secure memory unavailable");
        }
        sodium_memzero(data_, capacity_);
    }

    ~SecureBuffer() {
        reset();
    }

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept {
        moveFrom(std::move(other));
    }

    SecureBuffer& operator=(SecureBuffer&& other) noexcept {
        if (this != &other) {
            reset();
            moveFrom(std::move(other));
        }
        return *this;
    }

    unsigned char* data() noexcept { return data_; }
    const unsigned char* data() const noexcept { return data_; }

    std::size_t size() const noexcept { return size_; }
    std::size_t capacity() const noexcept { return capacity_; }
    bool empty() const noexcept { return size_ == 0; }

    void setSize(std::size_t newSize) {
        if (newSize > capacity_) {
            throw std::out_of_range("SecureBuffer size exceeds capacity");
        }
        if (newSize < size_) sodium_memzero(data_ + newSize, size_ - newSize);
        size_ = newSize;
    }

    void pushBack(unsigned char value) {
        if (size_ >= capacity_) {
            throw std::out_of_range("SecureBuffer capacity exceeded");
        }
        data_[size_++] = value;
    }

    void clear() noexcept {
        if (data_ != nullptr && capacity_ != 0) {
            sodium_memzero(data_, capacity_);
        }
        size_ = 0;
    }

private:
    void reset() noexcept {
        if (data_ != nullptr) {
            sodium_free(data_); // sodium_free() wipes before releasing memory.
        }
        data_ = nullptr;
        size_ = 0;
        capacity_ = 0;
    }

    void moveFrom(SecureBuffer&& other) noexcept {
        data_ = other.data_;
        size_ = other.size_;
        capacity_ = other.capacity_;
        other.data_ = nullptr;
        other.size_ = 0;
        other.capacity_ = 0;
    }

    unsigned char* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t capacity_ = 0;
};

} // namespace spm
