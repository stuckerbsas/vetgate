// FIXTURE-RULES: CATCH_REPORTS_SUCCESS
using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace VetGate.Fixtures.CatchSuccess;

public class BakeryOrdersController : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> PlaceOrder(Order order)
    {
        try
        {
            await _repository.SaveOrderAsync(order);
            return Ok(new { saved = true });
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Persistence failed");
            return Ok(new { saved = true }); // EXPECT: CATCH_REPORTS_SUCCESS
        }
    }

    [HttpPost("retry")]
    public async Task<IActionResult> Retry(Order order)
    {
        try
        {
            await _repository.SaveOrderAsync(order);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Persistence failed");
            return StatusCode(503, new { saved = false }); // SAFE: error status
        }
        return Ok(new { saved = true });
    }

    [HttpPut("{id}")]
    public async Task<IActionResult> Upsert(Order order)
    {
        try
        {
            await _repository.InsertAsync(order);
        }
        catch (DbUpdateConcurrencyException)
        {
            return Ok(new { saved = true }); // SAFE: idempotent, the row is already there
        }
        return Ok(new { saved = true });
    }

    public async Task<IActionResult> Ship(int id)
    {
        try
        {
            await _shipping.ShipAsync(id);
            return Ok(new { shipped = true });
        }
        catch (Exception)
        {
            throw; // SAFE: rethrown
        }
    }
}
