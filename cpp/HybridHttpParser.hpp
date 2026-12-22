#pragma once

#include "../nitrogen/generated/shared/c++/HybridHttpParserSpec.hpp"
#include "NetBindings.hpp"
#include <NitroModules/ArrayBuffer.hpp>
#include <string>

namespace margelo {
namespace nitro {
namespace net {

using namespace margelo::nitro;

class HybridHttpParser : public HybridHttpParserSpec {
public:
  HybridHttpParser(int mode) : HybridObject(TAG) {
    _id = net_http_parser_create(mode);
  }

  ~HybridHttpParser() { net_http_parser_destroy(_id); }

  HttpParsedMessage feed(const std::shared_ptr<ArrayBuffer> &data) override {
    if (!data)
      return HttpParsedMessage("", std::nullopt);

    char jsonBuf[8192];
    int res = net_http_parser_feed(_id, data->data(), data->size(), jsonBuf,
                                   sizeof(jsonBuf));

    if (res > 0) {
      // JSON Metadata successfully retrieved
      std::string metadata(jsonBuf, res);

      // Check if there is a body to fetch
      size_t bodyLen = net_http_parser_get_body(_id, nullptr, 0);
      std::optional<std::shared_ptr<ArrayBuffer>> body = std::nullopt;

      if (bodyLen > 0) {
        // Allocate and copy body
        auto ab = ArrayBuffer::allocate(bodyLen);
        net_http_parser_get_body(_id, ab->data(), bodyLen);
        body = ab;
      }

      return HttpParsedMessage(metadata, body);
    } else if (res == 0) {
      // Partial message
      return HttpParsedMessage("", std::nullopt);
    } else if (res < -3) {
      // Buffer too small, required size is -res
      size_t requiredSize = static_cast<size_t>(-res);
      std::vector<char> largerBuf(requiredSize + 1);
      res = net_http_parser_feed(_id, nullptr, 0, largerBuf.data(),
                                 requiredSize + 1);
      if (res > 0) {
        std::string metadata(largerBuf.data(), res);
        size_t bodyLen = net_http_parser_get_body(_id, nullptr, 0);
        std::optional<std::shared_ptr<ArrayBuffer>> body = std::nullopt;
        if (bodyLen > 0) {
          auto ab = ArrayBuffer::allocate(bodyLen);
          net_http_parser_get_body(_id, ab->data(), bodyLen);
          body = ab;
        }
        return HttpParsedMessage(metadata, body);
      }
      return HttpParsedMessage("ERROR: Re-parse failed after enlarging buffer",
                               std::nullopt);
    } else {
      // Error 分支：Rust 侧只会返回 -3（parser 不存在）；缓冲区不足是 < -3（上面已处理），
      // 解析失败则以 `ERROR:` 前缀的 metadata 走 res > 0 路径。原先的 -1/-2 分支
      // 是死代码（Rust 从不返回这两个值），已删除（C-M4）。
      std::string error;
      switch (res) {
      case -3:
        error = "ERROR: Parser not found";
        break;
      default:
        error = "ERROR: Unknown error";
        break;
      }
      return HttpParsedMessage(error, std::nullopt);
    }
  }

  void setMaxHeaderSize(double maxHeaderSize) override {
    if (maxHeaderSize >= 0) {
      net_http_parser_set_max_header_size(_id, static_cast<size_t>(maxHeaderSize));
    }
  }

private:
  uint32_t _id;
};

} // namespace net
} // namespace nitro
} // namespace margelo
