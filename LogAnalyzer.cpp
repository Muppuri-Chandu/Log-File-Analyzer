#include"LogAnalyzer.h"
#include<sstream>
#include<queue>
#include <ctime>
#include <iomanip>
#include <algorithm>
#include <sstream>
#include <cctype>


void LogAnalyzer::displayAllLogs()
{
    if(logs.empty())
    {
        cout << "No logs available" << endl;
        return;
    }

    cout << "\n========== ALL LOG RECORDS ==========\n";

    for(const auto &item : logs)
    {
        cout << "Timestamp : " << item.timestamp << endl;
        cout << "Level     : " << item.level << endl;
        cout << "IP Address: " << item.IP_address << endl;
        cout << "Message   : " << item.message << endl;

        cout << "----------------------------------\n";
    }

    cout << "Total logs: " << logs.size() << endl;
}


void LogAnalyzer::displayLogLevelFrequency()
{
    if(levelCount.empty())
    {
        cout << "No log-level information available" << endl;
        return;
    }

    cout << "\n========== LOG LEVEL FREQUENCY ==========\n";

    for(const auto &item : levelCount)
    {
        cout << item.first << " : "
             << item.second << endl;
    }
}


// Check whether the date and time are valid
bool isValidTimestamp(string date, string time)
{
    if(date.length() != 10 || time.length() != 8)
        return false;

    if(date[4] != '-' || date[7] != '-' ||
       time[2] != ':' || time[5] != ':')
        return false;

    for(int i = 0; i < date.length(); i++)
    {
        if(i == 4 || i == 7)
            continue;

        if(!isdigit(date[i]))
            return false;
    }

    for(int i = 0; i < time.length(); i++)
    {
        if(i == 2 || i == 5)
            continue;

        if(!isdigit(time[i]))
            return false;
    }

    int year  = stoi(date.substr(0, 4));
    int month = stoi(date.substr(5, 2));
    int day   = stoi(date.substr(8, 2));

    int hour   = stoi(time.substr(0, 2));
    int minute = stoi(time.substr(3, 2));
    int second = stoi(time.substr(6, 2));

    if(month < 1 || month > 12)
        return false;

    if(hour > 23 || minute > 59 || second > 59)
        return false;

    int daysInMonth[] = {
        31, 28, 31, 30, 31, 30,
        31, 31, 30, 31, 30, 31
    };

    bool leapYear = (year % 400 == 0) ||
                    (year % 4 == 0 && year % 100 != 0);

    if(leapYear)
        daysInMonth[1] = 29;

    if(day < 1 || day > daysInMonth[month - 1])
        return false;

    return true;
}


// Check whether the IP address is valid
bool isValidIP(string ip)
{
if(ip.empty() || ip.front() == '.' || ip.back() == '.')
    return false;
    stringstream ss(ip);
    string part;
    int count = 0;

    while(getline(ss, part, '.'))
    {
        if(part.empty())
            return false;

        for(char ch : part)
        {
            if(!isdigit(ch))
                return false;
        }

        int value = stoi(part);

        if(value < 0 || value > 255)
            return false;

        count++;
    }

    return count == 4;
}

void LogAnalyzer::countRequestsByTimeWindow(string startTimestamp, int durationMinutes)
{
    if(logs.empty())
    {
        cout << "No logs available" << endl;
        return;
    }

    if(durationMinutes <= 0)
    {
        cout << "Duration must be greater than zero" << endl;
        return;
    }

    // Convert the starting timestamp into time_t
    tm startTime = {};

    stringstream ss(startTimestamp);

    ss >> get_time(&startTime, "%Y-%m-%d %H:%M:%S");

    if(ss.fail())
    {
        cout << "Invalid timestamp format" << endl;
        return;
    }

    time_t start = mktime(&startTime);

    if(start == -1)
    {
        cout << "Invalid starting timestamp" << endl;
        return;
    }

    // Calculate the ending timestamp
    time_t end = start + (durationMinutes * 60);

    int count = 0;

    
    for(const auto &item : logs)
    {
        tm logTime = {};

        stringstream logStream(item.timestamp);

        logStream >> get_time(&logTime, "%Y-%m-%d %H:%M:%S");

        if(logStream.fail())
            continue;

        time_t current = mktime(&logTime);

        // Check whether the log falls inside the time window
        if(current >= start && current < end)
        {
            count++;

            cout << "\nTimestamp : " << item.timestamp << endl;
            cout << "Level     : " << item.level << endl;
            cout << "IP Address: " << item.IP_address << endl;
            cout << "Message   : " << item.message << endl;

            cout << "-----------------------------" << endl;
        }
    }

    cout << "\nTotal requests in the time window: " << count << endl;
}

bool isValidLevel(string level)
{
    if(level == "INFO" ||
       level == "WARN" ||
       level == "ERROR")
    {
        return true;
    }

    return false;
}

bool LogAnalyzer::readLogFile(string filename)
{
    ifstream fin(filename);

    if(!fin)
    {
        cout << "Unable to open file: " << filename << endl;
        return false;
    }

    // Clear previous data if the function is called again
    logs.clear();
    levelCount.clear();
    ipCount.clear();
    timelogs.clear();

    string line;
    int lineNumber = 0;
    int validCount = 0;
    int invalidCount = 0;

    while(getline(fin, line))
    {
        lineNumber++;

        string date, time, level, ip, message;

        stringstream ss(line);

        // Extract the required fields
        if(!(ss >> date >> time >> level >> ip))
        {
            cout << "Invalid record at line "
                 << lineNumber << endl;

            invalidCount++;
            continue;
        }

        // Extract the remaining text as message
        getline(ss >> ws, message);

        // Validate timestamp
        if(!isValidTimestamp(date, time))
        {
            cout << "Invalid timestamp at line "
                 << lineNumber << endl;

            invalidCount++;
            continue;
        }

        // Validate IP address
        if(!isValidIP(ip))
        {
            cout << "Invalid IP address at line "
                 << lineNumber << endl;

            invalidCount++;
            continue;
        }

	// Validate level
	if(!isValidLevel(level))
	{
                cout << "Invalid log level at line "
                          << lineNumber << endl;

	    	invalidCount++;
	        continue;
	}

        // Validate message
        if(message.empty())
        {
            cout << "Missing message at line "
                 << lineNumber << endl;

            invalidCount++;
            continue;
        }

        // Create a LogEntry object
        LogEntry entry;

        entry.timestamp = date + " " + time;
        entry.level = level;
        entry.IP_address = ip;
        entry.message = message;

        // Store only valid records
        logs.push_back(entry);

        // Update frequency containers
        levelCount[level]++;
        ipCount[ip]++;
        timelogs.insert({entry.timestamp, entry});

        validCount++;
    }

    if(fin.bad())
    {
        cout << "Error occurred while reading the file" << endl;
        fin.close();
        return false;
    }

    fin.close();

    cout << "\nFile processing completed!\n";
    cout << "Valid records   : " << validCount << endl;
    cout << "Invalid records : " << invalidCount << endl;
    cout << "Total stored    : " << logs.size() << endl;

    return true;
}


void LogAnalyzer::searchByIP(string ip)
{
	
	int flag=0;
	for(const auto &item : logs)
	{
		if(ip==item.IP_address)
		{
			flag=1;
			cout<<"Timestamp : "<<item.timestamp<<endl;
			cout<<"Level : "<<item.level<<endl;
			cout<<"IP Address : "<<item.IP_address<<endl;
			cout<<"Message : "<<item.message<<endl;
			cout<<"-----------------------------"<<endl;
		}
	}
	if(flag==0)
	{
		cout<<"No logs found"<<endl;
	}
}


void LogAnalyzer::searchByDate(string date)
{
	
	int count=0;
	cout<<date<<" Logs"<<endl;
	
	for(const auto &item : logs)
	{
		string logDate=item.timestamp.substr(0,item.timestamp.find(' '));
		if(date==logDate)
		{
			
			count++;
			cout<<item.timestamp<<"  "<<item.level<<"  "<<item.IP_address<<"  "<<item.message<<endl;
		}
	}
	if(count==0)
	{
		cout<<"No logs on this "<<date<<endl;
	}
	cout<<"Total  records on this date  "<<count<<endl;
	cout<<"-----------------------------"<<endl;
}

void LogAnalyzer::filterByLevel(string level)
{
	
	int count=0;
	cout<<level<<" Logs"<<endl;
	for(const auto &item : logs)
	{
		if(level==item.level)
		{
			
			count++;
			cout<<item.timestamp<<"  "<<item.level<<"  "<<item.IP_address<<"  "<<item.message<<endl;
		}
	}
	if(count==0)
	{
		cout<<"No "<<level<<" logs found"<<endl;
	}
	cout<<"Total "<<level<<" records = "<<count<<endl;
	cout<<"-----------------------------"<<endl;

}

void LogAnalyzer::sortByTimestamp()
{
	if(logs.empty())
	{
		cout<<"No logs available"<<endl;
		return;
	}
	/*sort(logs.begin(),logs.end(),[](const LogEntry &a,const LogEntry &b)
	{
		return a.timestamp < b.timestamp;
	});
	*/
	for(int i=0;i<logs.size()-1;i++)
	{
		for(int j=0;j<logs.size()-i-1;j++)
		{
			if(logs[j].timestamp > logs[j+1].timestamp)
			{
				LogEntry temp=logs[j];
				logs[j]=logs[j+1];
				logs[j+1]=temp;
			}
		}
	}
	for(const auto &item : logs)
	{
		cout<<item.timestamp<<"  "<<item.level<<"  "<<item.IP_address<<"  "<<item.message<<endl;
	}
}

void LogAnalyzer::displayTopIPs()
{
    if(ipCount.empty())
    {
        cout << "No IPs available" << endl;
        return;
    }

    vector<pair<string, int>> ranking;

    // Step 1: Copy IP address and request count
    for(const auto &item : ipCount)
    {
        ranking.push_back(item);
    }

    // Step 2: Bubble sort in descending order
    for(int i = 0; i < ranking.size() - 1; i++)
    {
        for(int j = 0; j < ranking.size() - i - 1; j++)
        {
            if(ranking[j].second < ranking[j + 1].second)
            {
                pair<string, int> temp = ranking[j];

                ranking[j] = ranking[j + 1];

                ranking[j + 1] = temp;
            }
        }
    }

    // Step 3: Display top 3 IP addresses
    cout << "\nTop 3 Frequent IP Addresses:\n";

    int limit = ranking.size();

    if(limit > 3)
        limit = 3;

    for(int i = 0; i < limit; i++)
    {
        cout << ranking[i].first << "  ->  "
             << ranking[i].second << "  requests" << endl;
    }
}

void LogAnalyzer::searchByKeyword(string keyword)
{
    if(logs.empty())
    {
        cout << "No logs available" << endl;
        return;
    }

    // Convert search keyword to lowercase
    transform(keyword.begin(), keyword.end(), keyword.begin(),
              [](unsigned char ch)
              {
                  return tolower(ch);
              });

    int count = 0;

    cout << "\nSearch results for: " << keyword << endl;

    for(const auto &item : logs)
    {
        string message = item.message;

        // Convert message to lowercase
        transform(message.begin(), message.end(), message.begin(),
                  [](unsigned char ch)
                  {
                      return tolower(ch);
                  });

        if(message.find(keyword) != string::npos)
        {
            count++;

            cout << "Timestamp : " << item.timestamp << endl;
            cout << "Level     : " << item.level << endl;
            cout << "IP Address: " << item.IP_address << endl;
            cout << "Message   : " << item.message << endl;

            cout << "--------------------------------" << endl;
        }
    }

    if(count == 0)
        cout << "No matching logs found" << endl;
    else
        cout << "Total matching records: " << count << endl;
}
