using System.Data.SqlClient;

namespace Shop.Services;

public class ReportStore
{
    private readonly SqlConnection _db = new SqlConnection("Server=.;Database=r;Trusted_Connection=True");

    public List<string> ByOwner(string owner)
    {
        var result = new List<string>();
        var sql = "SELECT Id FROM Reports WHERE Owner = '" + owner + "'";
        using var cmd = new SqlCommand(sql, _db); // EXPECT: SQL_INJ
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            result.Add(reader.GetString(0));
        }
        return result;
    }
}
