// FIXTURE-RULES: SYNC_OVER_ASYNC
// .Result on a Task from an *Async call blocks the thread like .Wait() / GetAwaiter().GetResult().
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.SyncResult;

public class ReportsController : ControllerBase
{
    private readonly IReportService _reports;

    public IActionResult Get(int id)
    {
        var report = _reports.BuildAsync(id).Result; // EXPECT: SYNC_OVER_ASYNC
        _reports.RefreshAsync(id).Wait(); // EXPECT: SYNC_OVER_ASYNC
        var parsed = Parse(id).Result; // SAFE: not an *Async call (a result object's property)
        return Ok(report);
    }

    public async Task<IActionResult> GetAsync(int id)
    {
        var report = await _reports.BuildAsync(id); // SAFE
        return Ok(report.Result);
    }

    private static Outcome Parse(int id) => new Outcome(id);
}
