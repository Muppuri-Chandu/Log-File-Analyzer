// Log parsing, validation, searching, sorting and statistical analysis.

#include"LogAnalyzer.h"
#include<sstream>
#include<queue>
#include <ctime>
#include <iomanip>
#include <algorithm>
#include <sstream>
#include <cctype>


// Display every valid record in the current vector order and print the total.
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


// Display the frequency of each log level from the ordered map.
void LogAnalyzer::displayLogLevelFrequency()
{
    if(levelCount.empty())
    {
        cout << "No log-level information available" << endl;
        return;
    }

    cout << "\n========== LOG LEVEL FREQUENCY ==========\n";

    // A map iterates in key order; each pair holds a level and its count.
    for(const auto &item : levelCount)
    {
        cout << item.first << " : "
             << item.second << endl;
    }
}


// Check whether the date and time are valid
// Validate date/time format, numeric ranges and calendar dates, including leap years.
bool isValidTimestamp(string date, string time)
{
    if(date.length() != 10 || time.length() != 8)
        return false;

    if(date[4] != '-' || date[7] != '-' ||
       time[2] != ':' || time[5] != ':')
        return false;

    // Verify that all non-separator characters in the date are digits.
    for(int i = 0; i < date.length(); i++)
    {
        if(i == 4 || i == 7)
            continue;

        if(!isdigit(date[i]))
            return false;
    }

    // Apply the same digit check to the time fields.
    for(int i = 0; i < time.length(); i++)
    {
        if(i == 2 || i == 5)
            continue;

        if(!isdigit(time[i]))
            return false;
    }

    // Convert validated numeric substrings for calendar and range checks.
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

    // February is adjusted to 29 days for a leap year.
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
// Validate dotted-decimal IPv4 addresses using four numeric octets.
bool isValidIP(string ip)
{
if(ip.empty() || ip.front() == '.' || ip.back() == '.')
    return false;
    stringstream ss(ip);
    string part;
    int count = 0;

    // Split the address at dots and validate each octet.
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

// Display and count records in the interval [start, end), excluding the end timestamp.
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

    // Convert calendar time to a comparable local-time value.
    time_t start = mktime(&startTime);

    if(start == -1)
    {
        cout << "Invalid starting timestamp" << endl;
        return;
    }

    // Calculate the ending timestamp
    time_t end = start + (durationMinutes * 60); // Convert minutes to seconds.

    int count = 0;

    
    for(const auto &item : logs)
    {
        // Parse each stored timestamp into a calendar-time structure.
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

// Accept only the three supported, case-sensitive log levels.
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

// Read the input file, reject invalid records and populate all four STL containers.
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

    // Process one complete line at a time, retaining line numbers for diagnostics.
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
        levelCount[level]++; // Count occurrences of this log level.
        ipCount[ip]++; // Count requests from this IP address.
        timelogs.insert({entry.timestamp, entry}); // Maintain a timestamp-ordered index; duplicates are allowed.

        validCount++;
    }

    // Distinguish a stream I/O error from normal end-of-file.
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


// Find records whose IP address exactly matches the supplied address.
void LogAnalyzer::searchByIP(string ip)
{
	
	int flag=0; // Tracks whether at least one matching IP was found.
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


// Find records on the specified date, regardless of their time.
void LogAnalyzer::searchByDate(string date)
{
	
	int count=0;
	cout<<date<<" Logs"<<endl;
	
	for(const auto &item : logs)
	{
		// Extract only the date portion before the separating space.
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

// Display records matching the requested log level, including ERROR records.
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

// Sort the stored vector in ascending timestamp order using bubble sort.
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
	// Fixed-width YYYY-MM-DD HH:MM:SS strings sort chronologically.
	// Each bubble-sort pass moves the largest remaining timestamp to the end.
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

// Rank IP addresses by request count and display up to three results.
void LogAnalyzer::displayTopIPs()
{
    if(ipCount.empty())
    {
        cout << "No IPs available" << endl;
        return;
    }

    // Copy hash-map entries into a vector so they can be reordered by count.
    vector<pair<string, int>> ranking;

    // Step 1: Copy IP address and request count
    for(const auto &item : ipCount)
    {
        ranking.push_back(item);
    }

    // Step 2: Bubble sort in descending request-count order (not IP order).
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

    // Equal counts retain the hash-map iteration order; no tie-break rule is applied.
    int limit = ranking.size();

    if(limit > 3)
        limit = 3;

    for(int i = 0; i < limit; i++)
    {
        cout << ranking[i].first << "  ->  "
             << ranking[i].second << "  requests" << endl;
    }
}

// Search message text for a case-insensitive substring without modifying stored logs.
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
        string message = item.message; // Work on a copy to preserve original text.

        // Convert message to lowercase
        transform(message.begin(), message.end(), message.begin(),
                  [](unsigned char ch)
                  {
                      return tolower(ch);
                  });

        // find() returns npos when the keyword is absent.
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
