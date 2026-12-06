// Data structure representing a single server log record.

#include<iostream>
#include<cstring>
using namespace std;

struct LogEntry
{
	string timestamp; // Combined date and time: YYYY-MM-DD HH:MM:SS.
	string level; // Supported severity: INFO, WARN or ERROR.
	string IP_address; // Source IPv4 address.
	string message; // Remaining descriptive text of the log record.
};
