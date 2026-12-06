// LogAnalyzer interface and STL containers used to maintain log data.

#include"LogEntry.h"
#include<vector>
#include<map>
#include<unordered_map>
#include<fstream>
#include<string>
#include<utility>
#include<algorithm>
class LogAnalyzer
{
	private:
	vector<LogEntry> logs; // Stores all valid records in their current display order.
	map<string,int>levelCount; // Log level -> occurrence count, ordered by level.
	unordered_map<string,int>ipCount; // IP address -> request count using hashing.
	multimap<string,LogEntry>timelogs; // Timestamp index allowing duplicate keys.

	public:
	// Operations exposed to the menu; internal containers remain private.
	// Display every valid record in the current vector order and print the total.
	void displayAllLogs();
	// Display the frequency of each log level from the ordered map.
	void displayLogLevelFrequency();
	// Read the input file, reject invalid records and populate all four STL containers.
	bool readLogFile(string filename);
	// Find records whose IP address exactly matches the supplied address.
	void searchByIP(string ip);
	// Find records on the specified date, regardless of their time.
	void searchByDate(string date);
	// Display records matching the requested log level, including ERROR records.
	void filterByLevel(string level);
	// Sort the stored vector in ascending timestamp order using bubble sort.
	void sortByTimestamp();	
	// Rank IP addresses by request count and display up to three results.
	void displayTopIPs();
	// Search message text for a case-insensitive substring without modifying stored logs.
	void searchByKeyword(string keyword);
	// Display and count records in the interval [start, end), excluding the end timestamp.
	void countRequestsByTimeWindow(string startTime,
				 int duration);
};

