// Entry point and interactive menu for the log file analyzer.

#include "LogAnalyzer.h"

int main()
{
    // Create the analyzer that owns the log records and statistics.
    LogAnalyzer obj;

    // Load the input file before offering any analysis operations.
    if(!obj.readLogFile("logfile.txt"))
    {
        return 1;
    }

    int choice;

    // Repeat the menu until the user selects Exit.
    do
    {
        cout << "\n========== LOG FILE ANALYZER ==========\n";

        cout << "1. Display All Logs\n";
        cout << "2. Display Log Level Frequency\n";
        cout << "3. Search Logs By IP\n";
        cout << "4. Filter Logs By Level\n";
        cout << "5. Search Logs By Date\n";
        cout << "6. Sort Logs By Timestamp\n";
        cout << "7. Display Top 3 IP Addresses\n";
        cout << "8. Search Logs By Keyword\n";
        cout << "9. Count Requests By Time Window\n";
        cout << "10. Exit\n";

	cout << "\nEnter your choice: ";

	// Recover from non-numeric menu input by clearing the stream and discarding the line.
	if(!(cin >> choice))
	{
  	  cout << "Invalid input! Please enter a number.\n";

    	 cin.clear();
   	 cin.ignore(10000, '\n');

    	continue;
	}
        // Dispatch the selected operation to the LogAnalyzer object.
        switch(choice)
        {
       	    case 1: // Display all stored records.
         	   obj.displayAllLogs();
    			break;

	    case 2: // Show counts grouped by log level.
    		   obj.displayLogLevelFrequency();
    			break;
            case 3: // Read an IP address and find exact matches.
            {
                string ip;
                cout << "Enter IP address: ";
                cin >> ip;
                obj.searchByIP(ip);
                break;
            }

            case 4: // Filter records by the requested log level.
            {
                string level;
                cout << "Enter log level: ";
                cin >> level;
                obj.filterByLevel(level);
                break;
            }

            case 5: // Find all records for a calendar date.
            {
                string date;
                cout << "Enter date (YYYY-MM-DD): ";
                cin >> date;
                obj.searchByDate(date);
                break;
            }

            case 6: // Sort and display records chronologically.
                obj.sortByTimestamp();
                break;

            case 7: // Show the three most frequent IP addresses.
                obj.displayTopIPs();
                break;

            case 8: // Read a single keyword and search message text.
            {
                string keyword;
                cout << "Enter keyword: ";
                cin >> keyword;
                obj.searchByKeyword(keyword);
                break;
            }

            case 9: // Read a start timestamp and duration in minutes.
            {
                string timestamp;
                int duration;

                cout << "Enter starting timestamp (YYYY-MM-DD HH:MM:SS): ";
                // Consume leading whitespace so getline reads the complete timestamp.
                cin >> ws;
                getline(cin, timestamp);

                cout << "Enter duration in minutes: ";
                cin >> duration;

                obj.countRequestsByTimeWindow(timestamp, duration);
                break;
            }

            case 10: // Terminate the menu loop.
                cout << "Exiting Log File Analyzer...\n";
                break;

            default:
                cout << "Invalid choice! Try again.\n";
        }

    } while(choice != 10);

    return 0;
}
