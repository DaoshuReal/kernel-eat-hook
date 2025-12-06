#include "logger.h"
#include <cstdarg>

namespace logger
{
    void log(const char* format, ...)
    {
        va_list args;
        va_start(args, format);
        vDbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, format, args);
        va_end(args);
    }
}
