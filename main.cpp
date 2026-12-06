#include "LogAnalyzer.h"

int main()
{
    LogAnalyzer obj;

    if(!obj.readLogFile("logfile.txt"))
    {
        return 1;
    }

    int choice;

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

	if(!(cin >> choice))
	{
  	  cout << "Invalid input! Please enter a number.\n";

    	 cin.clear();
   	 cin.ignore(10000, '\n');

    	continue;
	}
        switch(choice)
        {
       	    case 1:
         	   obj.displayAllLogs();
    			break;

	    case 2:
    		   obj.displayLogLevelFrequency();
    			break;
            case 3:
            {
                string ip;
                cout << "Enter IP address: ";
                cin >> ip;
                obj.searchByIP(ip);
                break;
            }

            case 4:
            {
                string level;
                cout << "Enter log level: ";
                cin >> level;
                obj.filterByLevel(level);
                break;
            }

            case 5:
            {
                string date;
                cout << "Enter date (YYYY-MM-DD): ";
                cin >> date;
                obj.searchByDate(date);
                break;
            }

            case 6:
                obj.sortByTimestamp();
                break;

            case 7:
                obj.displayTopIPs();
                break;

            case 8:
            {
                string keyword;
                cout << "Enter keyword: ";
                cin >> keyword;
                obj.searchByKeyword(keyword);
                break;
            }

            case 9:
            {
                string timestamp;
                int duration;

                cout << "Enter starting timestamp (YYYY-MM-DD HH:MM:SS): ";
                cin >> ws;
                getline(cin, timestamp);

                cout << "Enter duration in minutes: ";
                cin >> duration;

                obj.countRequestsByTimeWindow(timestamp, duration);
                break;
            }

            case 10:
                cout << "Exiting Log File Analyzer...\n";
                break;

            default:
                cout << "Invalid choice! Try again.\n";
        }

    } while(choice != 10);

    return 0;
}
