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
	vector<LogEntry> logs;
	map<string,int>levelCount;
	unordered_map<string,int>ipCount;
	multimap<string,LogEntry>timelogs;

	public:
	void displayAllLogs();
	void displayLogLevelFrequency();
	bool readLogFile(string filename);
	void searchByIP(string ip);
	void searchByDate(string date);
	void filterByLevel(string level);
	void sortByTimestamp();	
	void displayTopIPs();
	void searchByKeyword(string keyword);
	void countRequestsByTimeWindow(string startTime,
				 int duration);
};

