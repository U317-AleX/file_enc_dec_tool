#pragma once

#include "core/Engine.h"
#include "core/Errors.h"

#include <QString>

namespace fenc::ui {

QString humanSize(quint64 bytes);
QString fingerprintText(const uint8_t* p, size_t n);
QString stageText(Stage s);
QString modeText(Mode m);
QString errorTitle(ErrorCode c);

} // namespace fenc::ui
