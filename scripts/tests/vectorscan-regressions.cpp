// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright (c) 2018-2019, Intel Corporation
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *  * Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *  * Neither the name of Intel Corporation nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
// Regression expressions and UTF-8 conversion derived from Vectorscan's
// unit/hyperscan/regressions.cpp (Intel/VectorCamp/Arm; see its LICENSE).
// Diagnose #417 independently, without modifying the pinned dependency tests.
#include <hs.h>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

static std::string Utf8LossyDecode(const std::string &input)
{
    std::string output;
    for (size_t i = 0; i < input.size(); ++i) {
        const unsigned char c = input[i];
        if (c < 0x80) {
            output += c;
        } else if (c < 0xc0) {
            output += "\xef\xbf\xbd";
        } else if (c < 0xe0) {
            if (i + 1 < input.size() && (input[i + 1] & 0xc0) == 0x80) {
                output += c;
                output += input[++i];
            } else {
                output += "\xef\xbf\xbd";
            }
        } else if (c < 0xf0) {
            if (i + 2 < input.size() && (input[i + 1] & 0xc0) == 0x80 &&
                    (input[i + 2] & 0xc0) == 0x80) {
                output += c;
                output += input[++i];
                output += input[++i];
            } else {
                output += "\xef\xbf\xbd";
            }
        } else {
            output += "\xef\xbf\xbd";
        }
    }
    return output;
}

static int Match(unsigned, unsigned long long, unsigned long long, unsigned, void *context)
{
    ++*static_cast<size_t *>(context);
    return 0;
}

static size_t Count(const char *expression, const std::string &data)
{
    hs_database_t *db = nullptr;
    hs_compile_error_t *error = nullptr;
    if (hs_compile(expression, 0, HS_MODE_BLOCK, nullptr, &db, &error) != HS_SUCCESS) {
        std::string message = error ? error->message : "hs_compile failed";
        hs_free_compile_error(error);
        throw std::runtime_error(message);
    }
    hs_scratch_t *scratch = nullptr;
    if (hs_alloc_scratch(db, &scratch) != HS_SUCCESS) {
        hs_free_database(db);
        throw std::runtime_error("hs_alloc_scratch failed");
    }
    size_t matches = 0;
    const auto result = hs_scan(db, data.data(), static_cast<unsigned>(data.size()),
            0, scratch, Match, &matches);
    hs_free_scratch(scratch);
    hs_free_database(db);
    if (result != HS_SUCCESS)
        throw std::runtime_error("hs_scan failed");
    return matches;
}

int main(int argc, char **argv)
try {
    if (argc != 2 || hs_valid_platform() != HS_SUCCESS)
        throw std::runtime_error("Pass the upstream lh3lh3 fixture; SSE4.2 is required");
    const char *expressions[] = {
        "([a-zA-Z][a-zA-Z0-9]*)://([^ /]+)(/[^ ]*)?|([^ @]+)@([^ @]+)",
        "([^ @]+)@([^ @]+)"};
    const size_t expected[] = {888987, 232354};
    bool passed = true;
    std::cout << "hs_version: " << hs_version() << "\nhs_valid_platform: success\n";
    for (bool binary : {false, true}) {
        std::ifstream file(argv[1], std::ios::in | (binary ? std::ios::binary : std::ios::openmode(0)));
        if (!file)
            throw std::runtime_error("Cannot open fixture");
        std::ostringstream buffer;
        buffer << file.rdbuf();
        const auto data = Utf8LossyDecode(buffer.str());
        for (size_t i = 0; i < 2; ++i) {
            const auto count = Count(expressions[i], data);
            std::cout << (binary ? "binary" : "text") << " expression " << i
                      << ": " << count << " matches; expected " << expected[i]
                      << "; decoded bytes " << data.size() << '\n';
            if (binary && count != expected[i])
                passed = false;
        }
    }
    return passed ? 0 : 1;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
